//! Dedicated per worker transport independent active HTTP/2 epoll slab reactor
//! (`H2Reactor`).
//!
//! Integrated directly into each worker's `run_worker_accept_root` alongside
//! `PlainH1Reactor` via Tokio `AsyncFd<caph_sys::Epoll>`:
//! - Defaults to buffered userspace `rustls::ServerConnection`
//!   ([`RawRustlsStream`]) with `set_buffer_limit(68 KiB)`, `TCP_NOTSENT_LOWAT
//!   = 64 KiB`, and ONE reusable per worker [`GatherSlab`] (`68 KiB`), while
//!   retaining opt in Linux kTLS ([`RawKtlsStream`] under `CAPH_KTLS=1`) and
//!   loopback mock transports behind [`H2ReactorTransport`].
//! - ONE reusable per worker [`TerminalRun`] (`2048 B`) scratch loaned during
//!   each slot's bounded Phase A RX drain so pipelined small responses group
//!   into `H1..Hn, D1..Dn` via Commit 1's `TDG`, then sealed and detached back
//!   to the worker before leaving the slot.
//! - Unified deduplicated FIFO `ready_queue` (`VecDeque<usize>` + per slot
//!   `in_ready_queue: bool`) with `H2_SERVICE_BUDGET = 1` (`64 KiB` TX quantum
//!   per bulk slot visit) and `ACTIVE_POLL_WINDOW = Duration::ZERO` (zero busy
//!   spin, Proof #26 `h2_fifo_fairness_and_flush_batch_drain`, verified via
//!   `nxmath` `lean_check` Lean 4.36.0 record `e41fd138d291-spze4g3s` rather
//!   than `verification/src/proofs.rs`).
//! - Two Phase `Ready Set Flush` (`RSF`): Phase A defers pure inline sub 16 KiB
//!   outputs (`0 < pending < 16 KiB`, no segmented `SharedDataRun`, no partial
//!   ciphertext pending) into a deduplicated worker local `FlushBatch` (cap
//!   `H2_MAX_FLUSH_SLOTS = 64`, draining early as soon as 16 entries are
//!   queued), while bulk/segmented outputs flush immediately using one `64 KiB`
//!   TX quantum. Phase B unconditionally drains EVERY entry in `FlushBatch` at
//!   the end of every tick (even when `MAX_DRIVE_WALL_TIME` triggers during
//!   Phase A), skipping stale slots whose generation changed.
//! - Decoupled `EPOLLIN` under TX backpressure: NEVER escalates when `EPOLLIN`
//!   fires while TX reaches `H2_REACTOR_INTAKE_CAP` (`128 KiB`); pauses reading
//!   (`EPOLLOUT` only) with zero CPU spin and automatically resumes once TX
//!   drains to or below `H2_REACTOR_INTAKE_RESUME` (`64 KiB`).
//! - Asynchronous static file miss completion inside `H2Reactor`: cold or stale
//!   `serveFiles` misses submit onto Commit 1's shared bounded FS pool via
//!   `files::try_submit_fs_bg` (coalesced per `(route, path, accept-encoding)`
//!   with bounded in flight caps) and wake the reactor via its Linux `eventfd`,
//!   verifying `(slot_idx, generation)` and stream liveness before writing the
//!   response directly onto the live HTTP/2 connection with zero escalation.
//! - Seamless zero byte loss escalation to Tokio [`super::Driver`] ONLY for
//!   genuine slow paths (`reverseProxy`, request bodies, `access_log`,
//!   conditional/range requests, `> 512 KiB` disk streaming, dynamic
//!   compression, half closed blocked EOF drain, or blocked `try_shutdown`),
//!   strictly calling `detach_terminal_scratch()` / `seal_terminal()` and
//!   `epoll.del(fd)` BEFORE `into_tokio_rustls()` / `into_tokio_ktls()`.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    future::Future,
    io::{self, IoSlice},
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use caph_config::Handler;
use caph_http::h2::{Connection, Event, server::TerminalRun};
use caph_sys::{Epoll, EpollEvent, EventFd};
use caph_tls::{
    GatherSlab, H2_TLS_CIPHER_SLAB, RawKtlsStream, RawRustlsStream, ServerTcpTls, TlsReadEvent,
};
use tokio::io::unix::AsyncFd;

use super::drive::{
    ABORT_FLUSH, EscalatedDeadlines, H2_INPUT_CAP, H2_INPUT_DESIRED_SPARE,
    H2_KTLS_TCP_NOTSENT_LOWAT, H2_RX_TAIL_DETACH_MAX, H2_SERVICE_BUDGET, H2_TCP_NOTSENT_LOWAT,
    H2_TLS_BUFFER_LIMIT, H2_TLS_PLAINTEXT_BATCH, H2_TLS_RECORD_LEN, H2ConnCore,
    KTLS_OUTPUT_IOV_LIMIT, SHUTDOWN_GRACE, StallNotsent, StallPoll, StaticCacheMiss,
    WorkerRouteMemo, plan_backward_trim, report_connection_failure,
};
use crate::{
    admission::Admitted,
    conn::deadline_after,
    downstream::ConnInfo,
    files::{self, H2StaticLoadOutcome, H2StaticLoadRequest, H2StaticLoadStart},
    runtime::Shared,
    server::ConnGuard,
};

/// Maximum active HTTP/2 connections held in one worker's `H2Reactor` slab;
/// excess connections seamlessly fall back to Tokio `h2::serve`.
const MAX_H2_REACTOR_SLOTS: usize = 4096;
/// Maximum epoll events retrieved per `epoll_wait(0)` call.
const MAX_EPOLL_EVENTS: usize = 128;
/// Maximum ready H2 slots serviced in one `poll_drive` Phase A batch before
/// yielding to sibling accept, plain H1, TLS, and H3 work on the same worker.
const MAX_SLOTS_PER_DRIVE: usize = 64;
/// Maximum deduplicated Phase A deferred small inline slots buffered in
/// `FlushBatch` (absolute cap, Proof #26 `h2_fifo_fairness_and_flush_batch_drain`,
/// `nxmath` `lean_check` Lean 4.36.0 record `e41fd138d291-spze4g3s`).
const H2_MAX_FLUSH_SLOTS: usize = 64;
/// Intermediate deferred `FlushBatch` drain threshold keeping small inline
/// responses bounded in residence time at high connection concurrency while
/// preserving cross slot coalescing and unconditional Phase B draining.
const H2_FLUSH_DRAIN_THRESHOLD: usize = 16;
/// Maximum wall time spent in one `poll_drive` Phase A batch before stopping
/// new Phase A admissions (Phase B ALWAYS drains `FlushBatch` unconditionally).
const MAX_DRIVE_WALL_TIME: Duration = Duration::from_micros(1000);
/// Sample `drive_start.elapsed()` every N cheap inline slot visits (always
/// checking immediately after any bulk TX >= 16 KiB or between sub rounds).
const WALL_CHECK_STRIDE: usize = 4;
/// Maximum productive deduplicated FIFO sub rounds executed inside one
/// `poll_drive` under the shared `MAX_SLOTS_PER_DRIVE` and
/// `MAX_DRIVE_WALL_TIME` budgets.
const MAX_PRODUCTIVE_ROUNDS: usize = 2;
/// Active busy spin window is permanently disabled (`Duration::ZERO`, Proof #26
/// `h2_fifo_fairness_and_flush_batch_drain`, `nxmath` `lean_check` Lean 4.36.0
/// record `e41fd138d291-spze4g3s`).
const ACTIVE_POLL_WINDOW: Duration = Duration::ZERO;
/// Maximum bounded socket reads per slot visit while draining RX to `EAGAIN`.
const MAX_RX_READS_PER_VISIT: usize = 8;
/// Maximum TLS control progress steps (`TlsReadEvent::Progress`) per read step.
const MAX_TLS_PROGRESS_STEPS: usize = 16;
/// Maximum distinct in flight async static file FS jobs per worker reactor.
const MAX_INFLIGHT_FS_JOBS: usize = 256;
/// Maximum total coalesced static file stream waiters across one worker reactor.
const MAX_INFLIGHT_FS_WAITERS: usize = 4096;
/// Maximum coalesced static file waiters applied per `poll_drive` before
/// yielding to ready slot TX so cold completion fan out never monopolizes a
/// worker tick.
const MAX_FS_COMPLETION_WAITERS_PER_DRIVE: usize = 128;
/// Reserved 64 bit epoll token for the worker's `eventfd` wakeup descriptor
/// (cannot collide with any `encode_token(idx < 4096, gen)`).
const EVENTFD_TOKEN: u64 = u64::MAX;
/// Maximum consecutive non EINTR epoll errors retried immediately before
/// backing off to a timer tick.
const MAX_CONSECUTIVE_EPOLL_ERRS: u8 = 4;
/// Timer backoff delay (ms) after persistent non EINTR epoll errors.
const EPOLL_ERR_BACKOFF_MS: u64 = 10;

const _: () = assert!(H2_SERVICE_BUDGET == 1);
const _: () = assert!(ACTIVE_POLL_WINDOW.is_zero());

/// Packs `(slot_idx, nonzero_gen)` into a 64 bit epoll token.
#[inline]
pub(crate) const fn encode_token(slot_idx: usize, generation: u32) -> u64 {
    ((generation as u64) << 32) | ((slot_idx as u32) as u64)
}

/// Unpacks `(slot_idx, gen)` from a 64 bit epoll token.
#[inline]
pub(crate) const fn decode_token(token: u64) -> (usize, u32) {
    ((token as u32) as usize, (token >> 32) as u32)
}

/// Captures monotonic time ONCE per bounded reactor tick.
#[derive(Clone, Copy, Debug)]
struct BatchClock {
    now: Instant,
    now_ms: u64,
}

impl BatchClock {
    #[inline]
    fn capture(epoch: Instant) -> Self {
        let now = Instant::now();
        let now_ms = now
            .saturating_duration_since(epoch)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        Self { now, now_ms }
    }
}

/// Nonblocking RX step outcome returned by [`H2ReactorTransport::try_read_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportRead {
    /// Decrypted HTTP/2 plaintext bytes appended to `dst`.
    Bytes(usize),
    /// Clean TLS `close_notify` (or clean transport EOF on mock sockets).
    CleanEof,
    /// TLS control plane progress (such as `KeyUpdate` or partial TLS record)
    /// with no application plaintext yielded yet.
    ControlProgress,
}

/// Per slot adaptive transmit credit state machine enforcing strict
/// ciphertext first draining under socket backpressure without penalizing
/// recovered connections (`baseline-h2` stays permanently in
/// [`Self::Flowing`]; Proof #30 `8f80eda89c1c-75criqwk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum TxCreditState {
    /// Normal uncongested flow: stage up to `H2_TLS_PLAINTEXT_BATCH` (`64 KiB`).
    Flowing,
    /// Socket hit `WouldBlock` or returned with residual ciphertext
    /// (`wants_write() == true`). Stage `0` new plaintext while `wants_write()`
    /// stays true (always draining existing ciphertext first); once pending
    /// ciphertext drains cleanly (`!wants_write()`), transition to
    /// [`Self::Recovering`].
    Blocked,
    /// Residual ciphertext finished draining after backpressure
    /// (`!wants_write()`): resume with the full fair `H2_TLS_PLAINTEXT_BATCH`
    /// (`64 KiB`) quantum so recovered connections never suffer asymmetric
    /// tail starvation against `Flowing` peers. A clean flush with zero
    /// `WouldBlock` returns immediately to [`Self::Flowing`]; any stall
    /// returns to [`Self::Blocked`].
    Recovering,
}

impl TxCreditState {
    /// Maximum plaintext bytes allowed to be staged on a TX visit when
    /// `wants_write` reflects whether residual ciphertext or TLS control
    /// records are queued in the transport (`txCredit _ true = 0`,
    /// `txCredit 0 false = 65536`, `txCredit 2 false = 65536`).
    #[inline]
    pub(super) const fn plaintext_quantum(self, wants_write: bool) -> usize {
        if wants_write {
            return 0;
        }
        match self {
            Self::Flowing | Self::Recovering => H2_TLS_PLAINTEXT_BATCH,
            Self::Blocked => 0,
        }
    }

    /// Advances credit state after attempting to drain pre existing pending
    /// ciphertext or TLS control records (`wants_write()` was `true`).
    #[inline]
    pub(super) fn on_drain_existing(&mut self, still_wants_write: bool, would_block: bool) {
        if still_wants_write || would_block {
            *self = Self::Blocked;
        } else if *self == Self::Blocked {
            *self = Self::Recovering;
        }
    }

    /// Prepares credit state before staging new plaintext when `!wants_write()`
    /// and returns the fair bounded plaintext quantum for this TX turn.
    #[inline]
    pub(super) fn enter_stage_phase(&mut self) -> usize {
        if *self == Self::Blocked {
            *self = Self::Recovering;
        }
        self.plaintext_quantum(false)
    }

    /// Advances credit state after staging `staged_plaintext` bytes and
    /// flushing ciphertext to the socket.
    #[inline]
    pub(super) fn on_flush_result(
        &mut self,
        staged_plaintext: usize,
        still_wants_write: bool,
        would_block: bool,
    ) {
        if still_wants_write || would_block {
            *self = Self::Blocked;
        } else if staged_plaintext > 0 || *self == Self::Recovering {
            *self = Self::Flowing;
        }
    }
}

/// Result of flushing at most one adaptive TX quantum on a reactor transport.
enum RawFlushOutcome {
    Done {
        wrote_bytes: usize,
    },
    Running {
        wrote_bytes: usize,
        out_empty: bool,
        flush_pending: bool,
    },
}

/// Nonblocking transport contract driven by [`H2ReactorCore`]. Implemented for
/// [`RawRustlsStream`] (primary default), [`RawKtlsStream`] (opt in
/// `CAPH_KTLS=1`), [`H2Stream`] (unified production enum), and loopback mock
/// transports in unit tests.
trait H2ReactorTransport: Unpin + 'static {
    fn as_raw_fd(&self) -> RawFd;

    /// True when decrypted application plaintext is already buffered inside the
    /// TLS layer and drainable without a new `EPOLLIN`.
    fn has_buffered_plaintext(&self) -> bool;

    /// True when the transport has already observed a clean TLS `close_notify`
    /// alert so a follow up `try_read_into` yields `TransportRead::CleanEof`
    /// locally without waiting for TCP FIN or another `EPOLLIN`.
    fn peer_closed(&self) -> bool {
        false
    }

    /// True when encrypted ciphertext or TLS control records remain unsent.
    fn wants_write(&self) -> bool;

    fn near_rekey_limit(&self) -> bool;

    fn unsent_bytes(&self) -> io::Result<usize>;

    fn try_read_into(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<TransportRead>;

    fn flush_output_quantum(
        &mut self,
        conn: &mut Connection,
        gather_slab: &mut GatherSlab,
        tx_credit: &mut TxCreditState,
        aborted_slow: bool,
        force_linger_abort: &mut bool,
    ) -> RawFlushOutcome;

    fn try_shutdown(&mut self, gather_slab: &mut GatherSlab) -> io::Result<()>;

    /// Hands ownership of the already deregistered transport and live
    /// [`H2ConnCore`] to Tokio's async HTTP/2 [`super::Driver`].
    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_events: Vec<Event>,
    );
}

/// Segmented vectored plaintext staging into [`RawRustlsStream`], kept
/// `#[inline(never)]` so pure inline single slice bursts skip `[IoSlice; 64]`
/// stack setup. Backward trims descriptor truncated multi record prefixes to
/// exact `16 KiB` TLS record multiples so intermediate writes avoid stub records.
#[inline(never)]
fn stage_segmented_raw_rustls_once(
    conn: &mut Connection,
    stream: &mut RawRustlsStream,
    max_bytes: usize,
) -> io::Result<usize> {
    let pending = conn.pending_output_len();
    let last_holder;
    let mut slices = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
    let (mut count, offered) = conn.fill_output_slices_capped(&mut slices, max_bytes);
    if count == 0 {
        return Ok(0);
    }
    if offered >= H2_TLS_RECORD_LEN && pending > offered {
        let rem = offered % H2_TLS_RECORD_LEN;
        if rem != 0 {
            let aligned = offered - rem;
            let (trimmed_count, last_keep) = plan_backward_trim(&slices, count, offered, aligned);
            count = trimmed_count;
            if count > 0 && last_keep < slices[count - 1].len() {
                last_holder = slices[count - 1];
                slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
            }
        }
    }
    stream.write_plaintext_vectored(&slices[..count])
}

/// Proactive per visit `HEADERS` intake cap and TX backpressure RX pause
/// watermark inside `H2Reactor` (`128 KiB` = `2 * H2_TLS_PLAINTEXT_BATCH`).
/// Aligning RX execution and epoll RX pausing to the exact same threshold
/// eliminates any `[128 KiB, 192 KiB)` no progress `EPOLLIN` readiness loop
/// while keeping two full `64 KiB` TX quanta primed for saturated `static-h2`
/// slots.
const H2_REACTOR_INTAKE_CAP: usize = 2 * H2_TLS_PLAINTEXT_BATCH;
/// Output watermark at or below which a backpressure paused `H2Reactor` slot
/// resumes `EPOLLIN` (`64 KiB` = `1 * H2_TLS_PLAINTEXT_BATCH`, providing one
/// full TX quantum of explicit hysteresis below `H2_REACTOR_INTAKE_CAP`).
const H2_REACTOR_INTAKE_RESUME: usize = H2_TLS_PLAINTEXT_BATCH;
const _: () = assert!(H2_REACTOR_INTAKE_RESUME < H2_REACTOR_INTAKE_CAP);
const _: () = assert!(H2_REACTOR_INTAKE_CAP <= caph_http::h2::server::INTAKE_PAUSE_WATER);

/// Batches plaintext HTTP/2 frames into [`RawRustlsStream`] up to the slot's
/// adaptive [`TxCreditState`] quantum (`64 KiB` in `Flowing` and `Recovering`
/// once `!wants_write()`, and strictly `0` while pending ciphertext drains in
/// `Blocked`) and flushes encrypted ciphertext (zero copy `sendmsg` for bulk
/// multi record ciphertext, worker local `GatherSlab` for tiny `<= 4 KiB`
/// fragments, strictly bounded at `H2_TLS_CIPHER_SLAB`).
fn flush_output_raw_rustls(
    conn: &mut Connection,
    stream: &mut RawRustlsStream,
    gather_slab: &mut GatherSlab,
    tx_credit: &mut TxCreditState,
    aborted_slow: bool,
    force_linger_abort: &mut bool,
) -> RawFlushOutcome {
    conn.seal_terminal();
    let mut wrote_bytes = stream.take_written_bytes();

    // Drain any residual ciphertext or queued TLS control reply (e.g. KeyUpdate)
    // FIRST before encrypting additional plaintext so ciphertext stays bounded
    // within `H2_TLS_CIPHER_SLAB` (`68 KiB`) and backpressured slots stage `0`
    // new plaintext while `stream.wants_write()` remains true.
    if stream.wants_write() {
        match stream.flush_ciphertext(gather_slab) {
            Ok(_) => {
                wrote_bytes += stream.take_written_bytes();
                let still_wants_write = stream.wants_write();
                tx_credit.on_drain_existing(still_wants_write, false);
                if still_wants_write {
                    return RawFlushOutcome::Running {
                        wrote_bytes,
                        out_empty: !conn.has_buffered_output(),
                        flush_pending: true,
                    };
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wrote_bytes += stream.take_written_bytes();
                tx_credit.on_drain_existing(stream.wants_write(), true);
                return RawFlushOutcome::Running {
                    wrote_bytes,
                    out_empty: !conn.has_buffered_output(),
                    flush_pending: true,
                };
            }
            Err(_) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
        }
    }

    let mut staged_plaintext = 0usize;
    if conn.has_buffered_output() {
        let quantum = tx_credit.enter_stage_phase();
        while conn.has_buffered_output() && staged_plaintext < quantum {
            let room = quantum - staged_plaintext;
            let write_res = if let Some(inline) = conn.inline_output_slice() {
                let send_len = inline.len().min(room);
                stream.write_plaintext(&inline[..send_len])
            } else {
                stage_segmented_raw_rustls_once(conn, stream, room)
            };
            match write_res {
                Ok(0) => break,
                Ok(n) => {
                    conn.advance_output(n);
                    staged_plaintext += n;
                }
                Err(_) => {
                    wrote_bytes += stream.take_written_bytes();
                    if aborted_slow {
                        *force_linger_abort = true;
                    }
                    return RawFlushOutcome::Done { wrote_bytes };
                }
            }
        }
    }

    let mut flush_pending = false;
    if stream.wants_write() {
        match stream.flush_ciphertext(gather_slab) {
            Ok(_) => {
                wrote_bytes += stream.take_written_bytes();
                if stream.wants_write() {
                    flush_pending = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wrote_bytes += stream.take_written_bytes();
                flush_pending = true;
            }
            Err(_) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
        }
    }

    tx_credit.on_flush_result(staged_plaintext, stream.wants_write(), flush_pending);

    let out_empty = !conn.has_buffered_output();
    if out_empty && !flush_pending && !stream.wants_write() && conn.is_finished() {
        return RawFlushOutcome::Done { wrote_bytes };
    }
    RawFlushOutcome::Running {
        wrote_bytes,
        out_empty,
        flush_pending,
    }
}

impl H2ReactorTransport for RawRustlsStream {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        RawRustlsStream::as_raw_fd(self)
    }

    #[inline]
    fn has_buffered_plaintext(&self) -> bool {
        RawRustlsStream::has_buffered_plaintext(self)
    }

    #[inline]
    fn peer_closed(&self) -> bool {
        RawRustlsStream::peer_closed(self)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        RawRustlsStream::wants_write(self)
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        false
    }

    #[inline]
    fn unsent_bytes(&self) -> io::Result<usize> {
        RawRustlsStream::unsent_bytes(self)
    }

    fn try_read_into(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<TransportRead> {
        // Surface an already observed TLS `close_notify` with zero remaining
        // plaintext locally without waiting on socket space or another read.
        if !self.has_buffered_plaintext() && self.peer_closed() {
            return Ok(TransportRead::CleanEof);
        }
        if max_len == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // Always drain already decrypted `rustls` plaintext first, even when
        // no new `EPOLLIN` arrived (`!wants_read()` while buffer is nonempty).
        if self.has_buffered_plaintext() {
            let n = self.drain_plaintext_into(dst, max_len)?;
            if n > 0 {
                return Ok(TransportRead::Bytes(n));
            }
            if self.peer_closed() {
                return Ok(TransportRead::CleanEof);
            }
        }
        for _ in 0..MAX_TLS_PROGRESS_STEPS {
            match self.try_read_tls_and_process()? {
                TlsReadEvent::PlaintextAvailable(_) => {
                    let n = self.drain_plaintext_into(dst, max_len)?;
                    if n > 0 {
                        return Ok(TransportRead::Bytes(n));
                    }
                    if self.peer_closed() {
                        return Ok(TransportRead::CleanEof);
                    }
                }
                TlsReadEvent::CleanEof => return Ok(TransportRead::CleanEof),
                TlsReadEvent::Progress => {
                    // Surface immediately if a TLS 1.3 `KeyUpdate` queued
                    // outbound control records so the reactor flushes promptly.
                    if self.wants_write() {
                        return Ok(TransportRead::ControlProgress);
                    }
                }
            }
        }
        Ok(TransportRead::ControlProgress)
    }

    fn flush_output_quantum(
        &mut self,
        conn: &mut Connection,
        gather_slab: &mut GatherSlab,
        tx_credit: &mut TxCreditState,
        aborted_slow: bool,
        force_linger_abort: &mut bool,
    ) -> RawFlushOutcome {
        flush_output_raw_rustls(
            conn,
            self,
            gather_slab,
            tx_credit,
            aborted_slow,
            force_linger_abort,
        )
    }

    #[inline]
    fn try_shutdown(&mut self, gather_slab: &mut GatherSlab) -> io::Result<()> {
        RawRustlsStream::try_shutdown(self, gather_slab)
    }

    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_events: Vec<Event>,
    ) {
        debug_assert_eq!(core.conn.terminal_pending_len(), 0);
        match self.into_tokio_rustls() {
            Ok(tls) => {
                tokio::spawn(super::serve_escalated(
                    core,
                    tls,
                    admitted,
                    conn_guard,
                    deadlines,
                    initial_events,
                ));
            }
            Err(e) => {
                caph_obs::warn!("h2 reactor escalation into_tokio_rustls failed: {e}");
            }
        }
    }
}

/// Segmented vectored raw kTLS TX helper kept `#[inline(never)]` so pure
/// inline single slice sends never reserve `[IoSlice; 64]` on the stack.
#[inline(never)]
fn write_segmented_raw_ktls_once(
    conn: &mut Connection,
    stream: &mut RawKtlsStream,
    max_bytes: usize,
) -> io::Result<usize> {
    let pending = conn.pending_output_len();
    let last_holder;
    let mut slices = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
    let (mut count, offered) = conn.fill_output_slices_capped(&mut slices, max_bytes);
    if count == 0 {
        return Ok(0);
    }
    if offered >= H2_TLS_RECORD_LEN && pending > offered {
        let rem = offered % H2_TLS_RECORD_LEN;
        if rem != 0 {
            let aligned = offered - rem;
            let (trimmed_count, last_keep) = plan_backward_trim(&slices, count, offered, aligned);
            count = trimmed_count;
            if count > 0 && last_keep < slices[count - 1].len() {
                last_holder = slices[count - 1];
                slices[count - 1] = IoSlice::new(&last_holder[..last_keep]);
            }
        }
    }
    stream.try_write_vectored(&slices[..count])
}

/// Bounded adaptive quantum nonblocking kTLS TX flush (`CAPH_KTLS=1` opt in)
/// with zero `allow_tail_hold`.
fn flush_output_raw_ktls(
    conn: &mut Connection,
    stream: &mut RawKtlsStream,
    tx_credit: &mut TxCreditState,
    aborted_slow: bool,
    force_linger_abort: &mut bool,
) -> RawFlushOutcome {
    conn.seal_terminal();
    let mut wrote_bytes = stream.take_written_bytes();

    if stream.has_pending_control() {
        match stream.try_flush_control() {
            Ok(()) => {
                wrote_bytes += stream.take_written_bytes();
                tx_credit.on_drain_existing(false, false);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wrote_bytes += stream.take_written_bytes();
                tx_credit.on_drain_existing(true, true);
                return RawFlushOutcome::Running {
                    wrote_bytes,
                    out_empty: !conn.has_buffered_output(),
                    flush_pending: true,
                };
            }
            Err(_) => {
                wrote_bytes += stream.take_written_bytes();
                if aborted_slow {
                    *force_linger_abort = true;
                }
                return RawFlushOutcome::Done { wrote_bytes };
            }
        }
    }

    let mut flush_pending = false;
    let mut sent_plaintext = 0usize;
    if conn.has_buffered_output() {
        let quantum = tx_credit.enter_stage_phase();
        while conn.has_buffered_output() && sent_plaintext < quantum {
            let room = quantum - sent_plaintext;
            let write_res = if let Some(inline) = conn.inline_output_slice() {
                let mut send_len = inline.len().min(room);
                if inline.len() > send_len && send_len >= H2_TLS_RECORD_LEN {
                    send_len -= send_len % H2_TLS_RECORD_LEN;
                }
                stream.try_write(&inline[..send_len])
            } else {
                write_segmented_raw_ktls_once(conn, stream, room)
            };
            match write_res {
                Ok(0) => {
                    wrote_bytes += stream.take_written_bytes();
                    if aborted_slow {
                        *force_linger_abort = true;
                    }
                    return RawFlushOutcome::Done { wrote_bytes };
                }
                Ok(n) => {
                    conn.advance_output(n);
                    sent_plaintext += n;
                    let io_bytes = stream.take_written_bytes();
                    wrote_bytes += io_bytes.max(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wrote_bytes += stream.take_written_bytes();
                    flush_pending = true;
                    break;
                }
                Err(_) => {
                    wrote_bytes += stream.take_written_bytes();
                    if aborted_slow {
                        *force_linger_abort = true;
                    }
                    return RawFlushOutcome::Done { wrote_bytes };
                }
            }
        }
    }

    tx_credit.on_flush_result(sent_plaintext, stream.has_pending_control(), flush_pending);

    let out_empty = !conn.has_buffered_output();
    if out_empty && !flush_pending && !stream.has_pending_control() && conn.is_finished() {
        return RawFlushOutcome::Done { wrote_bytes };
    }
    RawFlushOutcome::Running {
        wrote_bytes,
        out_empty,
        flush_pending,
    }
}

impl H2ReactorTransport for RawKtlsStream {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        RawKtlsStream::as_raw_fd(self)
    }

    #[inline]
    fn has_buffered_plaintext(&self) -> bool {
        false
    }

    #[inline]
    fn peer_closed(&self) -> bool {
        RawKtlsStream::peer_closed(self)
    }

    #[inline]
    fn wants_write(&self) -> bool {
        RawKtlsStream::has_pending_control(self)
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        RawKtlsStream::near_rekey_limit(self)
    }

    #[inline]
    fn unsent_bytes(&self) -> io::Result<usize> {
        RawKtlsStream::unsent_bytes(self)
    }

    #[inline]
    fn try_read_into(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<TransportRead> {
        match RawKtlsStream::try_read_vec(self, dst, max_len)? {
            0 => Ok(TransportRead::CleanEof),
            n => Ok(TransportRead::Bytes(n)),
        }
    }

    fn flush_output_quantum(
        &mut self,
        conn: &mut Connection,
        _gather_slab: &mut GatherSlab,
        tx_credit: &mut TxCreditState,
        aborted_slow: bool,
        force_linger_abort: &mut bool,
    ) -> RawFlushOutcome {
        flush_output_raw_ktls(conn, self, tx_credit, aborted_slow, force_linger_abort)
    }

    #[inline]
    fn try_shutdown(&mut self, _gather_slab: &mut GatherSlab) -> io::Result<()> {
        RawKtlsStream::try_shutdown(self)
    }

    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_events: Vec<Event>,
    ) {
        debug_assert_eq!(core.conn.terminal_pending_len(), 0);
        match self.into_tokio_ktls() {
            Ok(tls) => {
                tokio::spawn(super::serve_escalated(
                    core,
                    tls,
                    admitted,
                    conn_guard,
                    deadlines,
                    initial_events,
                ));
            }
            Err(e) => {
                caph_obs::warn!("h2 reactor escalation into_tokio_ktls failed: {e}");
            }
        }
    }
}

/// Production HTTP/2 reactor transport: defaults to buffered userspace
/// [`RawRustlsStream`] while keeping opt in [`RawKtlsStream`] (`CAPH_KTLS=1`)
/// cleanly supported inside the same worker [`H2Reactor`].
#[allow(clippy::large_enum_variant)]
enum H2Stream {
    Rustls(RawRustlsStream),
    Ktls(Box<RawKtlsStream>),
}

impl H2ReactorTransport for H2Stream {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Rustls(s) => s.as_raw_fd(),
            Self::Ktls(s) => s.as_raw_fd(),
        }
    }

    #[inline]
    fn has_buffered_plaintext(&self) -> bool {
        match self {
            Self::Rustls(s) => s.has_buffered_plaintext(),
            Self::Ktls(s) => s.has_buffered_plaintext(),
        }
    }

    #[inline]
    fn peer_closed(&self) -> bool {
        match self {
            Self::Rustls(s) => s.peer_closed(),
            Self::Ktls(s) => s.peer_closed(),
        }
    }

    #[inline]
    fn wants_write(&self) -> bool {
        match self {
            Self::Rustls(s) => s.wants_write(),
            Self::Ktls(s) => s.wants_write(),
        }
    }

    #[inline]
    fn near_rekey_limit(&self) -> bool {
        match self {
            Self::Rustls(s) => s.near_rekey_limit(),
            Self::Ktls(s) => s.near_rekey_limit(),
        }
    }

    #[inline]
    fn unsent_bytes(&self) -> io::Result<usize> {
        match self {
            Self::Rustls(s) => s.unsent_bytes(),
            Self::Ktls(s) => s.unsent_bytes(),
        }
    }

    #[inline]
    fn try_read_into(&mut self, dst: &mut Vec<u8>, max_len: usize) -> io::Result<TransportRead> {
        match self {
            Self::Rustls(s) => s.try_read_into(dst, max_len),
            Self::Ktls(s) => s.try_read_into(dst, max_len),
        }
    }

    #[inline]
    fn flush_output_quantum(
        &mut self,
        conn: &mut Connection,
        gather_slab: &mut GatherSlab,
        tx_credit: &mut TxCreditState,
        aborted_slow: bool,
        force_linger_abort: &mut bool,
    ) -> RawFlushOutcome {
        match self {
            Self::Rustls(s) => s.flush_output_quantum(
                conn,
                gather_slab,
                tx_credit,
                aborted_slow,
                force_linger_abort,
            ),
            Self::Ktls(s) => s.flush_output_quantum(
                conn,
                gather_slab,
                tx_credit,
                aborted_slow,
                force_linger_abort,
            ),
        }
    }

    #[inline]
    fn try_shutdown(&mut self, gather_slab: &mut GatherSlab) -> io::Result<()> {
        match self {
            Self::Rustls(s) => s.try_shutdown(gather_slab),
            Self::Ktls(s) => H2ReactorTransport::try_shutdown(&mut **s, gather_slab),
        }
    }

    fn escalate_to_tokio(
        self,
        core: H2ConnCore,
        admitted: Admitted,
        conn_guard: ConnGuard,
        deadlines: EscalatedDeadlines,
        initial_events: Vec<Event>,
    ) {
        match self {
            Self::Rustls(s) => {
                s.escalate_to_tokio(core, admitted, conn_guard, deadlines, initial_events)
            }
            Self::Ktls(s) => {
                s.escalate_to_tokio(core, admitted, conn_guard, deadlines, initial_events)
            }
        }
    }
}

/// Established HTTP/2 connection queued for enrollment on the current worker's
/// [`H2Reactor`].
struct EnrolledH2Conn<T = H2Stream> {
    stream: T,
    shared: Arc<Shared>,
    info: ConnInfo,
    admitted: Admitted,
    conn_guard: ConnGuard,
}

struct H2ReactorIngress<T = H2Stream> {
    pending: Vec<EnrolledH2Conn<T>>,
    root_waker: Option<Waker>,
    active: bool,
    capacity_remaining: usize,
}

impl<T> H2ReactorIngress<T> {
    fn new(capacity: usize) -> Self {
        Self {
            pending: Vec::new(),
            root_waker: None,
            active: true,
            capacity_remaining: capacity,
        }
    }

    fn register_waker(&mut self, waker: &Waker) {
        match self.root_waker.as_ref() {
            Some(existing) if existing.will_wake(waker) => {}
            _ => self.root_waker = Some(waker.clone()),
        }
    }
}

thread_local! {
    static H2_WORKER_INGRESS: RefCell<Option<Rc<RefCell<H2ReactorIngress<H2Stream>>>>> =
        const { RefCell::new(None) };
}

struct H2ReactorScope {
    ingress: Option<Rc<RefCell<H2ReactorIngress<H2Stream>>>>,
}

impl Drop for H2ReactorScope {
    fn drop(&mut self) {
        let Some(ingress) = self.ingress.take() else {
            return;
        };
        {
            let mut ing = ingress.borrow_mut();
            ing.active = false;
            ing.root_waker = None;
            ing.pending.clear();
        }
        let _ = H2_WORKER_INGRESS.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_some_and(|cur| Rc::ptr_eq(cur, &ingress)) {
                *slot = None;
            }
        });
    }
}

/// Attempts to enroll an established `h2` TLS connection onto the current
/// worker's [`H2Reactor`].
///
/// Defaults to [`ServerTcpTls::into_raw_rustls`] (configuring `68 KiB`
/// `H2_TLS_CIPHER_SLAB` buffer limit and `TCP_NOTSENT_LOWAT = 64 KiB`), while
/// supporting opt in Linux kTLS (`CAPH_KTLS=1`) via
/// [`ServerTcpTls::into_raw_ktls`].
///
/// Returns `None` when the reactor took ownership (or the fd failed
/// deregistration cleanly, dropping all guards), or `Some((tls, info, admitted,
/// conn_guard))` untouched when no reactor is active on this thread, the slab
/// is full, shutdown has begun, or the TLS variant is an unsupported fallback.
pub(crate) fn try_enroll(
    shared: Arc<Shared>,
    mut tls: ServerTcpTls,
    info: ConnInfo,
    admitted: Admitted,
    conn_guard: ConnGuard,
) -> Option<(ServerTcpTls, ConnInfo, Admitted, ConnGuard)> {
    if shared.is_shutting_down() {
        return Some((tls, info, admitted, conn_guard));
    }
    let reserved = H2_WORKER_INGRESS.with(|slot| {
        let borrow = slot.borrow();
        let rc = borrow.as_ref()?;
        let mut ing = rc.borrow_mut();
        if !ing.active || ing.capacity_remaining == 0 {
            return None;
        }
        ing.capacity_remaining -= 1;
        Some(Rc::clone(rc))
    });
    let Some(ingress) = reserved else {
        return Some((tls, info, admitted, conn_guard));
    };

    let is_ktls = tls.is_ktls();
    let fd = tls.get_ref().as_raw_fd();
    let lowat = if is_ktls {
        H2_KTLS_TCP_NOTSENT_LOWAT
    } else {
        H2_TCP_NOTSENT_LOWAT
    };
    let _ = caph_sys::set_tcp_notsent_lowat(fd, lowat);

    // Strictly deregister from Tokio BEFORE enrolling in the reactor epoll.
    let stream = if !is_ktls {
        let _ = tls.take_written_bytes();
        match tls.into_raw_rustls() {
            Ok(Ok(mut raw)) => {
                raw.set_buffer_limit(Some(H2_TLS_CIPHER_SLAB));
                H2Stream::Rustls(raw)
            }
            Ok(Err(e)) => {
                caph_obs::warn!("h2 reactor enrollment into_raw_rustls failed: {e}");
                ingress.borrow_mut().capacity_remaining += 1;
                return None;
            }
            Err(tls) => {
                ingress.borrow_mut().capacity_remaining += 1;
                return Some((tls, info, admitted, conn_guard));
            }
        }
    } else {
        tls.set_buffer_limit(Some(H2_TLS_BUFFER_LIMIT));
        let _ = tls.take_written_bytes();
        match tls.into_raw_ktls() {
            Ok(Ok(raw)) => H2Stream::Ktls(Box::new(raw)),
            Ok(Err(e)) => {
                caph_obs::warn!("h2 reactor enrollment into_raw_ktls failed: {e}");
                ingress.borrow_mut().capacity_remaining += 1;
                return None;
            }
            Err(tls) => {
                ingress.borrow_mut().capacity_remaining += 1;
                return Some((tls, info, admitted, conn_guard));
            }
        }
    };

    let enrolled = EnrolledH2Conn {
        stream,
        shared,
        info,
        admitted,
        conn_guard,
    };
    let waker = {
        let mut ing = ingress.borrow_mut();
        if !ing.active {
            caph_obs::warn!("h2 reactor ingress inactive during enrollment; closing connection");
            return None;
        }
        ing.pending.push(enrolled);
        ing.root_waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EpollInterest {
    InRdhup,
    RwRdhup,
    OutOnly,
}

/// Compact per slot scheduling, backpressure, and generation metadata.
struct H2SlotMeta {
    next_deadline_ms: u64,
    fd: RawFd,
    generation: u32,
    shared_idx: u16,
    in_ready_queue: bool,
    in_flush_batch: bool,
    rx_paused: bool,
    pending_readable_or_hup: bool,
    epoll_interest: EpollInterest,
}

impl H2SlotMeta {
    const fn vacant() -> Self {
        Self {
            next_deadline_ms: u64::MAX,
            fd: -1,
            generation: 0,
            shared_idx: 0,
            in_ready_queue: false,
            in_flush_batch: false,
            rx_paused: false,
            pending_readable_or_hup: false,
            epoll_interest: EpollInterest::InRdhup,
        }
    }

    #[inline]
    const fn is_occupied(&self) -> bool {
        self.generation != 0
    }
}

/// In flight cold/stale `serveFiles` stream suspended inside `H2Reactor` while
/// the shared bounded FS pool loads the file off the worker thread.
struct PendingFsStream {
    stream_id: u32,
    request: Box<caph_http::fields::Request>,
    load_key: Arc<StaticLoadKey>,
}

/// Lazily `Box`ed live HTTP/2 connection state (0 live H2 conns = 0 boxes).
struct H2ConnSlot<T> {
    stream: T,
    core: H2ConnCore,
    admitted: Admitted,
    conn_guard: ConnGuard,
    grace_deadline: Option<Instant>,
    eof_deadline: Option<Instant>,
    abort_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
    pending_fs_streams: Vec<PendingFsStream>,
    tx_credit: TxCreditState,
}

impl<T: H2ReactorTransport> H2ConnSlot<T> {
    /// True when the transport already consumed a clean TLS `close_notify`
    /// that `H2ConnCore` has not yet observed.
    #[inline]
    fn has_pending_local_eof(&self) -> bool {
        self.stream.peer_closed() && !self.core.eof
    }
}

impl<T> H2ConnSlot<T> {
    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };
        if let Some(d) = self.abort_deadline {
            consider(d);
            return earliest;
        }
        if let Some(d) = self.core.next_header_deadline() {
            consider(d);
        }
        if let Some(d) = self.write_deadline {
            consider(d);
        }
        if !self.core.closing
            && let Some(d) = self.grace_deadline
        {
            consider(d);
        }
        if self.core.conn.active_streams() == 0
            && !self.core.closing
            && !self.core.aborted_slow
            && let Some(last) = self.core.last_fast_activity
        {
            if let Some(idle_dl) = last.checked_add(self.core.idle) {
                consider(idle_dl);
            }
            let output_idle =
                !self.core.conn.has_buffered_output() && !self.core.conn.has_pending_output();
            let trim_delay = self.core.idle_cache_trim_delay();
            if output_idle
                && self.core.has_trimmable_caches()
                && !trim_delay.is_zero()
                && let Some(trim_dl) = last.checked_add(trim_delay)
            {
                consider(trim_dl);
            }
        }
        earliest
    }
}

struct ReactorShared {
    shared: Arc<Shared>,
    shutdown_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutting_down: bool,
    live_slots: usize,
}

fn make_shutdown_wait(shared: &Shared) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let mut rx = shared.shutdown_signal();
    Box::pin(async move {
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
}

#[cold]
#[inline(never)]
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

/// Coalescing key for in flight static file FS pool loads on one worker reactor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StaticLoadKey {
    cache_key: files::FileCacheKey,
    path: Box<[u8]>,
    accept_encoding: Option<Box<[u8]>>,
}

/// Generation and stream tagged waiter suspended on an in flight FS pool load.
struct StaticWaiter {
    slot_idx: usize,
    generation: u32,
    stream_id: u32,
    head_only: bool,
    authority: Box<[u8]>,
}

struct StaticLoadCompletion {
    key: Arc<StaticLoadKey>,
    outcome: H2StaticLoadOutcome,
}

/// Completed static file FS job whose coalesced waiters are applied in bounded
/// slices across drives so large cold completion fan outs interleave with TX.
struct PendingFsCompletion {
    key: Arc<StaticLoadKey>,
    outcome: H2StaticLoadOutcome,
    waiters: VecDeque<StaticWaiter>,
    front_invalidated: bool,
}

/// Cross thread per worker completion queue backed by Linux `eventfd(2)` with
/// coalesced wakeup signaling (zero lost wakeups via `SeqCst` handshake).
struct FsCompletionQueue {
    eventfd: EventFd,
    armed: AtomicBool,
    queue: Mutex<VecDeque<StaticLoadCompletion>>,
}

impl FsCompletionQueue {
    fn new() -> io::Result<Self> {
        Ok(Self {
            eventfd: EventFd::new()?,
            armed: AtomicBool::new(false),
            queue: Mutex::new(VecDeque::new()),
        })
    }

    fn push(&self, completion: StaticLoadCompletion) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|p| p.into_inner());
            q.push_back(completion);
        }
        if !self.armed.swap(true, Ordering::SeqCst) {
            let _ = self.eventfd.signal();
        }
    }

    fn drain_into(&self, dst: &mut Vec<StaticLoadCompletion>) {
        let _ = self.eventfd.drain();
        self.armed.store(false, Ordering::SeqCst);
        let mut q = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        dst.extend(q.drain(..));
    }

    #[inline]
    fn has_pending(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }
}

/// Worker local Phase A -> Phase B deduplicated flush ticket queue (Proof #26
/// `h2_fifo_fairness_and_flush_batch_drain`, verified via `nxmath` `lean_check`
/// Lean 4.36.0 record `e41fd138d291-spze4g3s`). Keeps a paired preallocated
/// `drain_buf` swapped on every drain so steady state ticks perform zero heap
/// allocations.
struct FlushBatch {
    entries: Vec<(usize, u32)>,
    drain_buf: Vec<(usize, u32)>,
}

impl FlushBatch {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(H2_MAX_FLUSH_SLOTS),
            drain_buf: Vec::with_capacity(H2_MAX_FLUSH_SLOTS),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn clear(&mut self) {
        self.entries.clear();
        self.drain_buf.clear();
    }
}

enum PostSlotAction {
    Keep {
        need_epoll_out: bool,
        rx_paused: bool,
        requeue: bool,
    },
    DeferFlush {
        requeue_rx: bool,
    },
    Close {
        linger: bool,
    },
    Escalate {
        eof_deadline: Option<Instant>,
        initial_event: Option<Event>,
    },
}

/// Dedicated per worker transport independent active HTTP/2 epoll slab reactor
/// defaulting to buffered [`RawRustlsStream`] with opt in [`RawKtlsStream`].
pub(crate) struct H2Reactor(H2ReactorCore<H2Stream>);

impl H2Reactor {
    /// Creates a new per worker `H2Reactor` and installs its thread local
    /// enrollment queue for the lifetime of this reactor.
    pub(crate) fn new() -> io::Result<Self> {
        H2ReactorCore::new().map(Self)
    }

    /// Drives one bounded batch of active HTTP/2 connections inside
    /// `run_worker_accept_root`.
    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut tokio::time::Sleep>,
        timer_armed: &mut Option<tokio::time::Instant>,
        no_accept_or_timer_due: bool,
    ) -> bool {
        self.0
            .poll_drive(cx, timer, timer_armed, no_accept_or_timer_due)
    }

    /// Drains and closes all remaining slots on worker teardown.
    pub(crate) fn shutdown_drain(&mut self) {
        self.0.shutdown_drain();
    }
}

/// Transport independent HTTP/2 epoll slab reactor monomorphized over
/// [`H2Stream`] in production and over [`RawRustlsStream`], [`RawKtlsStream`],
/// or loopback mock transports in unit tests.
struct H2ReactorCore<T: H2ReactorTransport = H2Stream> {
    epoll_fd: AsyncFd<Epoll>,
    completions: Arc<FsCompletionQueue>,
    epoch: Instant,
    meta: Vec<H2SlotMeta>,
    slots: Vec<Option<Box<H2ConnSlot<T>>>>,
    free_list: Vec<usize>,
    shareds: Vec<ReactorShared>,
    /// Unified deduplicated FIFO ready queue (`in_ready_queue` membership).
    ready_queue: VecDeque<usize>,
    /// Worker local Phase A -> Phase B deduplicated small inline flush queue.
    flush_batch: FlushBatch,
    /// ONE reusable `68 KiB` ciphertext gather slab per worker reactor.
    gather_slab: GatherSlab,
    /// ONE reusable `2048 B` TDG scratch per worker reactor.
    terminal_scratch: Option<Box<TerminalRun>>,
    /// ONE reusable `8 KiB` RX input scratch loaned per slot RX visit so idle
    /// and cleanly consumed connections retain `0 B` receive buffer capacity.
    rx_input_scratch: Vec<u8>,
    /// ONE lazily allocated worker owned 16x4 associative L1 route cache
    /// shared across all connections on this worker with zero locks/atomics.
    worker_route_memo: Option<Box<WorkerRouteMemo>>,
    /// Coalesced in flight async static file loads keyed by `(route, path, ae)`.
    pending_static_loads: HashMap<Arc<StaticLoadKey>, Vec<StaticWaiter>>,
    /// Completed static file FS loads awaiting bounded waiter application.
    pending_fs_completions: VecDeque<PendingFsCompletion>,
    inflight_fs_waiters: usize,
    /// Reusable worker local scratch buffers avoiding per tick heap allocations.
    scratch_static_misses: Vec<StaticCacheMiss>,
    scratch_completions: Vec<StaticLoadCompletion>,
    events: Box<[EpollEvent; MAX_EPOLL_EVENTS]>,
    ingress: Rc<RefCell<H2ReactorIngress<T>>>,
    _scope: H2ReactorScope,
    next_gen: u32,
    live_count: usize,
    earliest_deadline_ms: u64,
    max_slots: usize,
    max_drive_wall_time: Duration,
    epoll_err_streak: u8,
    epoll_retry_at_ms: Option<u64>,
    #[cfg(test)]
    epoll_out_arms: usize,
    #[cfg(test)]
    epoll_out_disarms: usize,
    #[cfg(test)]
    escalations: usize,
    #[cfg(test)]
    fs_jobs_submitted: usize,
    #[cfg(test)]
    phase_b_flushes: usize,
    #[cfg(test)]
    stale_flush_skips: usize,
}

impl H2ReactorCore<H2Stream> {
    pub(crate) fn new() -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let completions = Arc::new(FsCompletionQueue::new()?);
        epoll.add_persistent_in_rdhup(completions.eventfd.as_raw_fd(), EVENTFD_TOKEN)?;
        let epoll_fd = AsyncFd::new(epoll)?;
        let ingress = Rc::new(RefCell::new(H2ReactorIngress::new(MAX_H2_REACTOR_SLOTS)));
        H2_WORKER_INGRESS.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&ingress));
        });
        let scope = H2ReactorScope {
            ingress: Some(Rc::clone(&ingress)),
        };
        Ok(Self::from_parts(
            epoll_fd,
            completions,
            ingress,
            scope,
            MAX_H2_REACTOR_SLOTS,
        ))
    }
}

impl<T: H2ReactorTransport> H2ReactorCore<T> {
    fn from_parts(
        epoll_fd: AsyncFd<Epoll>,
        completions: Arc<FsCompletionQueue>,
        ingress: Rc<RefCell<H2ReactorIngress<T>>>,
        scope: H2ReactorScope,
        max_slots: usize,
    ) -> Self {
        Self {
            epoll_fd,
            completions,
            epoch: Instant::now(),
            meta: Vec::new(),
            slots: Vec::new(),
            free_list: Vec::new(),
            shareds: Vec::new(),
            ready_queue: VecDeque::new(),
            flush_batch: FlushBatch::new(),
            gather_slab: GatherSlab::new(),
            terminal_scratch: Some(Box::new(TerminalRun::new())),
            rx_input_scratch: Vec::with_capacity(H2_INPUT_DESIRED_SPARE),
            worker_route_memo: None,
            pending_static_loads: HashMap::new(),
            pending_fs_completions: VecDeque::new(),
            inflight_fs_waiters: 0,
            scratch_static_misses: Vec::new(),
            scratch_completions: Vec::new(),
            events: Box::new([EpollEvent::default(); MAX_EPOLL_EVENTS]),
            ingress,
            _scope: scope,
            next_gen: 1,
            live_count: 0,
            earliest_deadline_ms: u64::MAX,
            max_slots,
            max_drive_wall_time: MAX_DRIVE_WALL_TIME,
            epoll_err_streak: 0,
            epoll_retry_at_ms: None,
            #[cfg(test)]
            epoll_out_arms: 0,
            #[cfg(test)]
            epoll_out_disarms: 0,
            #[cfg(test)]
            escalations: 0,
            #[cfg(test)]
            fs_jobs_submitted: 0,
            #[cfg(test)]
            phase_b_flushes: 0,
            #[cfg(test)]
            stale_flush_skips: 0,
        }
    }

    #[cfg(test)]
    fn new_detached(max_slots: usize) -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let completions = Arc::new(FsCompletionQueue::new()?);
        epoll.add_persistent_in_rdhup(completions.eventfd.as_raw_fd(), EVENTFD_TOKEN)?;
        let epoll_fd = AsyncFd::new(epoll)?;
        let ingress = Rc::new(RefCell::new(H2ReactorIngress::new(max_slots)));
        let scope = H2ReactorScope { ingress: None };
        Ok(Self::from_parts(
            epoll_fd,
            completions,
            ingress,
            scope,
            max_slots,
        ))
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline]
    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        let next = g.wrapping_add(1);
        self.next_gen = if next == 0 { 1 } else { next };
        g
    }

    /// Rounds `at` UP to the nearest whole millisecond since `self.epoch` so a
    /// timer armed at `epoch + ms` is ALWAYS `>= at`, preventing sub millisecond
    /// busy loops between `clock.now_ms >= next_deadline_ms` and `clock.now >= dl`.
    #[inline]
    fn instant_to_ms_ceil(&self, at: Instant) -> u64 {
        let dur = at.saturating_duration_since(self.epoch);
        let ms = dur.as_millis();
        let ceil_ms = if !dur.subsec_nanos().is_multiple_of(1_000_000) {
            ms.saturating_add(1)
        } else {
            ms
        };
        ceil_ms.min(u128::from(u64::MAX)) as u64
    }

    fn intern_shared(&mut self, shared: &Arc<Shared>) -> u16 {
        if let Some(pos) = self
            .shareds
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.shared, shared))
        {
            let entry = &mut self.shareds[pos];
            entry.live_slots += 1;
            return pos as u16;
        }
        let shutting_down = shared.is_shutting_down();
        let shutdown_wait = make_shutdown_wait(shared);
        if let Some(pos) = self.shareds.iter().position(|entry| entry.live_slots == 0) {
            self.shareds[pos] = ReactorShared {
                shared: Arc::clone(shared),
                shutdown_wait,
                shutting_down,
                live_slots: 1,
            };
            return pos as u16;
        }
        let idx = self.shareds.len();
        self.shareds.push(ReactorShared {
            shared: Arc::clone(shared),
            shutdown_wait,
            shutting_down,
            live_slots: 1,
        });
        idx as u16
    }

    /// Enqueues occupied slot `idx` into the unified deduplicated FIFO
    /// `ready_queue` (`ready_queue.Nodup` + membership bit equivalence,
    /// Proof #26 `h2_fifo_fairness_and_flush_batch_drain`, `nxmath`
    /// `lean_check` Lean 4.36.0 record `e41fd138d291-spze4g3s`).
    #[inline]
    fn enqueue_ready(&mut self, idx: usize, readable_or_hup: bool) {
        let Some(meta) = self.meta.get_mut(idx) else {
            return;
        };
        if !meta.is_occupied() {
            return;
        }
        if readable_or_hup {
            meta.pending_readable_or_hup = true;
        }
        if !meta.in_ready_queue {
            meta.in_ready_queue = true;
            self.ready_queue.push_back(idx);
        }
    }

    #[inline]
    fn pop_ready(&mut self) -> Option<(usize, u32)> {
        let idx = self.ready_queue.pop_front()?;
        let meta = &mut self.meta[idx];
        debug_assert!(meta.is_occupied() && meta.in_ready_queue);
        meta.in_ready_queue = false;
        Some((idx, meta.generation))
    }

    fn enroll_one(&mut self, enrolled: EnrolledH2Conn<T>, now: Instant) -> Option<(usize, u32)> {
        if enrolled.shared.is_shutting_down() {
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                Vec::new(),
            );
            return None;
        }
        if self.live_count >= self.max_slots {
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                Vec::new(),
            );
            return None;
        }
        let idx = match self.free_list.pop() {
            Some(idx) => idx,
            None => {
                let idx = self.meta.len();
                self.meta.push(H2SlotMeta::vacant());
                self.slots.push(None);
                idx
            }
        };
        let generation = self.alloc_gen();
        let fd = enrolled.stream.as_raw_fd();
        let token = encode_token(idx, generation);
        if let Err(e) = self.epoll_fd.get_ref().add_persistent_in_rdhup(fd, token) {
            caph_obs::warn!("h2 reactor epoll_ctl ADD failed: {e}");
            self.free_list.push(idx);
            self.ingress.borrow_mut().capacity_remaining += 1;
            let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
            enrolled.stream.escalate_to_tokio(
                core,
                enrolled.admitted,
                enrolled.conn_guard,
                EscalatedDeadlines::default(),
                Vec::new(),
            );
            return None;
        }

        let shared_idx = self.intern_shared(&enrolled.shared);
        let core = H2ConnCore::new(enrolled.shared, enrolled.info, now);
        let slot = Box::new(H2ConnSlot {
            stream: enrolled.stream,
            core,
            admitted: enrolled.admitted,
            conn_guard: enrolled.conn_guard,
            grace_deadline: None,
            eof_deadline: None,
            abort_deadline: None,
            write_deadline: None,
            pending_fs_streams: Vec::new(),
            tx_credit: TxCreditState::Flowing,
        });
        let next_deadline_ms = slot
            .next_deadline()
            .map_or(u64::MAX, |d| self.instant_to_ms_ceil(d));

        self.meta[idx] = H2SlotMeta {
            next_deadline_ms,
            fd,
            generation,
            shared_idx,
            in_ready_queue: false,
            in_flush_batch: false,
            rx_paused: false,
            pending_readable_or_hup: false,
            epoll_interest: EpollInterest::InRdhup,
        };
        self.slots[idx] = Some(slot);
        self.live_count += 1;
        if next_deadline_ms < self.earliest_deadline_ms {
            self.earliest_deadline_ms = next_deadline_ms;
        }
        Some((idx, generation))
    }

    fn enroll_pending(&mut self, now: Instant) -> usize {
        let pending = {
            let mut ing = self.ingress.borrow_mut();
            if ing.pending.is_empty() {
                return 0;
            }
            std::mem::take(&mut ing.pending)
        };
        let mut added = 0usize;
        for conn in pending {
            if let Some((idx, _generation)) = self.enroll_one(conn, now) {
                self.enqueue_ready(idx, true);
                added += 1;
            }
        }
        added
    }

    /// Atomically removes slot `idx`, detaching any loaned `TerminalRun`
    /// scratch and deregistering `fd` from epoll STRICTLY FIRST before
    /// returning ownership of `H2ConnSlot` along with the `epoll.del` result.
    fn remove_slot(&mut self, idx: usize) -> (H2SlotMeta, Box<H2ConnSlot<T>>, io::Result<()>) {
        let meta = std::mem::replace(&mut self.meta[idx], H2SlotMeta::vacant());
        debug_assert!(meta.is_occupied(), "removing vacant h2 reactor slot");
        let del_res = self.epoll_fd.get_ref().del(meta.fd);
        let mut slot = self.slots[idx]
            .take()
            .expect("occupied h2 reactor slot has state");
        if let Some(scratch) = slot.core.conn.detach_terminal_scratch() {
            self.terminal_scratch = Some(scratch);
        }
        slot.core.conn.seal_terminal();
        if let Some(shared_entry) = self.shareds.get_mut(usize::from(meta.shared_idx)) {
            shared_entry.live_slots = shared_entry.live_slots.saturating_sub(1);
        }
        if meta.in_ready_queue
            && let Some(pos) = self.ready_queue.iter().position(|&i| i == idx)
        {
            self.ready_queue.remove(pos);
        }
        self.live_count = self.live_count.saturating_sub(1);
        if self.live_count == 0 {
            self.shareds.clear();
            self.ready_queue.clear();
            self.earliest_deadline_ms = u64::MAX;
        }
        self.free_list.push(idx);
        self.ingress.borrow_mut().capacity_remaining += 1;
        (meta, slot, del_res)
    }

    /// Removes a single cancelled stream waiter from `pending_static_loads`
    /// (or `pending_fs_completions` if its FS job already finished and awaits
    /// bounded application), immediately releasing its `inflight_fs_waiters`
    /// credit.
    fn prune_single_static_waiter(
        &mut self,
        slot_idx: usize,
        generation: u32,
        stream_id: u32,
        load_key: &StaticLoadKey,
    ) {
        if let Some(waiters) = self.pending_static_loads.get_mut(load_key)
            && let Some(pos) = waiters.iter().position(|w| {
                w.slot_idx == slot_idx && w.generation == generation && w.stream_id == stream_id
            })
        {
            waiters.remove(pos);
            debug_assert!(self.inflight_fs_waiters >= 1);
            self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(1);
            return;
        }
        let mut drop_idx = None;
        for (i, item) in self.pending_fs_completions.iter_mut().enumerate() {
            if &*item.key != load_key {
                continue;
            }
            if let Some(pos) = item.waiters.iter().position(|w| {
                w.slot_idx == slot_idx && w.generation == generation && w.stream_id == stream_id
            }) {
                item.waiters.remove(pos);
                debug_assert!(self.inflight_fs_waiters >= 1);
                self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(1);
                if item.waiters.is_empty() {
                    if !item.front_invalidated {
                        files::invalidate_front_cache_path(item.key.cache_key, &item.key.path);
                        item.front_invalidated = true;
                    }
                    drop_idx = Some(i);
                }
                break;
            }
        }
        if let Some(i) = drop_idx {
            self.pending_fs_completions.remove(i);
        }
    }

    /// Removes all pending static waiters belonging to a closing or escalating
    /// `(slot_idx, generation)` across `pending_static_loads` and
    /// `pending_fs_completions`, releasing their `inflight_fs_waiters` credits
    /// immediately instead of holding cap slots under reset/reconnect churn.
    fn prune_slot_static_waiters(
        &mut self,
        slot_idx: usize,
        generation: u32,
        pending_streams: &[PendingFsStream],
    ) {
        if pending_streams.is_empty() {
            return;
        }
        let mut seen_ptrs: Vec<*const StaticLoadKey> =
            Vec::with_capacity(pending_streams.len().min(8));
        for pending in pending_streams {
            let ptr = Arc::as_ptr(&pending.load_key);
            if seen_ptrs.contains(&ptr) {
                continue;
            }
            seen_ptrs.push(ptr);
            let load_key = &*pending.load_key;
            if let Some(waiters) = self.pending_static_loads.get_mut(load_key) {
                let before = waiters.len();
                waiters.retain(|w| !(w.slot_idx == slot_idx && w.generation == generation));
                let removed = before - waiters.len();
                debug_assert!(self.inflight_fs_waiters >= removed);
                self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(removed);
            }
            for item in &mut self.pending_fs_completions {
                if &*item.key != load_key {
                    continue;
                }
                let before = item.waiters.len();
                item.waiters
                    .retain(|w| !(w.slot_idx == slot_idx && w.generation == generation));
                let removed = before - item.waiters.len();
                debug_assert!(self.inflight_fs_waiters >= removed);
                self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(removed);
                if item.waiters.is_empty() && !item.front_invalidated {
                    files::invalidate_front_cache_path(item.key.cache_key, &item.key.path);
                    item.front_invalidated = true;
                }
            }
        }
        self.pending_fs_completions
            .retain(|item| !item.waiters.is_empty());
    }

    /// Discards unapplied `pending_fs_completions` when `live_count == 0`,
    /// accurately releasing every discarded waiter from `inflight_fs_waiters`
    /// and ensuring front cache invalidation still applies cleanly.
    fn discard_pending_fs_completions(&mut self) {
        while let Some(item) = self.pending_fs_completions.pop_front() {
            let dropped = item.waiters.len();
            debug_assert!(
                self.inflight_fs_waiters >= dropped,
                "inflight_fs_waiters underflow on empty reactor: {} < {}",
                self.inflight_fs_waiters,
                dropped
            );
            self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(dropped);
            if !item.front_invalidated {
                files::invalidate_front_cache_path(item.key.cache_key, &item.key.path);
            }
        }
    }

    fn close_slot(&mut self, idx: usize, apply_linger: bool) {
        let (meta, slot, del_res) = self.remove_slot(idx);
        self.prune_slot_static_waiters(idx, meta.generation, &slot.pending_fs_streams);
        if let Err(e) = del_res
            && e.kind() != io::ErrorKind::NotFound
        {
            caph_obs::warn!("h2 reactor epoll_ctl DEL failed on close: {e}");
        }
        if let Some((error, location)) = slot.core.conn.failure() {
            report_connection_failure(
                error,
                location,
                &slot.core.info.remote,
                slot.core.conn.trace(),
            );
        }
        if apply_linger || slot.core.force_linger_abort {
            let _ = caph_sys::set_linger_abort(meta.fd);
        }
        drop(slot);
    }

    fn escalate_slot(
        &mut self,
        idx: usize,
        eof_deadline: Option<Instant>,
        initial_event: Option<Event>,
        now: Instant,
    ) {
        let (meta, mut slot, del_res) = self.remove_slot(idx);
        self.prune_slot_static_waiters(idx, meta.generation, &slot.pending_fs_streams);
        if let Err(e) = del_res
            && e.kind() != io::ErrorKind::NotFound
        {
            caph_obs::warn!(
                "h2 reactor epoll_ctl DEL failed before escalation; closing cleanly: {e}"
            );
            if let Some((error, location)) = slot.core.conn.failure() {
                report_connection_failure(
                    error,
                    location,
                    &slot.core.info.remote,
                    slot.core.conn.trace(),
                );
            }
            drop(slot);
            return;
        }
        #[cfg(test)]
        {
            self.escalations += 1;
        }
        let mut initial_events = Vec::with_capacity(
            slot.pending_fs_streams.len() + usize::from(initial_event.is_some()),
        );
        for pending in slot.pending_fs_streams.drain(..) {
            initial_events.push(Event::Request {
                stream: pending.stream_id,
                request: pending.request,
                end_stream: true,
            });
        }
        if let Some(ev) = initial_event {
            initial_events.push(ev);
        }
        // Preserve the EOF drain deadline across EVERY escalation path whenever
        // `core.eof` is set so Tokio `serve_escalated` never runs without an
        // EOF deadline, preferring any stored `slot.eof_deadline` over a newly
        // supplied fallback.
        let effective_eof_deadline = slot.eof_deadline.or(eof_deadline).or_else(|| {
            slot.core
                .eof
                .then(|| deadline_after(now, slot.core.idle.min(SHUTDOWN_GRACE)))
        });
        let deadlines = EscalatedDeadlines {
            grace_deadline: slot.grace_deadline.filter(|_| !slot.core.closing),
            eof_deadline: effective_eof_deadline,
            abort_deadline: slot.abort_deadline,
            write_deadline: slot.write_deadline,
        };
        slot.stream.escalate_to_tokio(
            slot.core,
            slot.admitted,
            slot.conn_guard,
            deadlines,
            initial_events,
        );
    }

    /// Closes every live connection cleanly on worker shutdown (deregistering
    /// every fd from epoll before dropping transports and linear guards).
    pub(crate) fn shutdown_drain(&mut self) {
        let pending = {
            let mut ing = self.ingress.borrow_mut();
            std::mem::take(&mut ing.pending)
        };
        drop(pending);
        self.ready_queue.clear();
        self.flush_batch.clear();
        for meta in &mut self.meta {
            meta.in_ready_queue = false;
            meta.in_flush_batch = false;
        }
        for idx in 0..self.meta.len() {
            if self.meta[idx].is_occupied() {
                self.close_slot(idx, false);
            }
        }
        self.shareds.clear();
        self.pending_static_loads.clear();
        self.pending_fs_completions.clear();
        self.inflight_fs_waiters = 0;
        self.earliest_deadline_ms = u64::MAX;
        self.epoll_err_streak = 0;
        self.epoll_retry_at_ms = None;
    }

    fn refresh_shareds(&mut self, cx: &mut Context<'_>) -> bool {
        let mut any_shutting_down = false;
        for entry in &mut self.shareds {
            if entry.live_slots == 0 {
                continue;
            }
            if !entry.shutting_down
                && (entry.shared.is_shutting_down()
                    || entry.shutdown_wait.as_mut().poll(cx).is_ready())
            {
                entry.shutting_down = true;
            }
            if entry.shutting_down {
                any_shutting_down = true;
            }
        }
        any_shutting_down
    }

    fn update_slot_epoll_interest(&mut self, idx: usize, desired: EpollInterest) -> bool {
        let meta = &mut self.meta[idx];
        let prev = meta.epoll_interest;
        if desired == prev {
            return true;
        }
        let token = encode_token(idx, meta.generation);
        let fd = meta.fd;
        let res = match desired {
            EpollInterest::InRdhup => self.epoll_fd.get_ref().modify_in_rdhup(fd, token),
            EpollInterest::RwRdhup => self.epoll_fd.get_ref().modify_rw_rdhup(fd, token),
            EpollInterest::OutOnly => self.epoll_fd.get_ref().modify_out(fd, token),
        };
        match res {
            Ok(()) => {
                let prev_out = matches!(prev, EpollInterest::RwRdhup | EpollInterest::OutOnly);
                let next_out = matches!(desired, EpollInterest::RwRdhup | EpollInterest::OutOnly);
                #[cfg(test)]
                {
                    if !prev_out && next_out {
                        self.epoll_out_arms += 1;
                    } else if prev_out && !next_out {
                        self.epoll_out_disarms += 1;
                    }
                }
                let _ = (prev_out, next_out);
                self.meta[idx].epoll_interest = desired;
                true
            }
            Err(_) => false,
        }
    }

    fn update_slot_deadline(&mut self, idx: usize) {
        let next_ms = self.slots[idx]
            .as_deref()
            .and_then(H2ConnSlot::next_deadline)
            .map_or(u64::MAX, |d| self.instant_to_ms_ceil(d));
        self.meta[idx].next_deadline_ms = next_ms;
        if next_ms < self.earliest_deadline_ms {
            self.earliest_deadline_ms = next_ms;
        }
    }

    fn wait_zero_retry_eintr(epoll: &Epoll, events: &mut [EpollEvent]) -> io::Result<usize> {
        loop {
            match epoll.wait(events, 0) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn epoll_wait_zero(&mut self) -> io::Result<usize> {
        Self::wait_zero_retry_eintr(self.epoll_fd.get_ref(), &mut *self.events)
    }

    fn record_epoll_err(&mut self, clock: BatchClock, more_work: &mut bool) {
        self.epoll_err_streak = self.epoll_err_streak.saturating_add(1);
        if self.epoll_err_streak >= MAX_CONSECUTIVE_EPOLL_ERRS {
            self.epoll_retry_at_ms = Some(clock.now_ms.saturating_add(EPOLL_ERR_BACKOFF_MS));
        } else {
            *more_work = true;
        }
    }

    /// Drains newly completed async static file FS jobs from `eventfd` into
    /// `self.pending_fs_completions` and applies at most `*waiter_budget`
    /// remaining waiters across the entire `poll_drive()` invocation so cold
    /// completion bursts interleave smoothly with ready socket TX.
    fn drain_fs_completions(&mut self, now: Instant, waiter_budget: &mut usize) -> usize {
        self.scratch_completions.clear();
        self.completions.drain_into(&mut self.scratch_completions);
        for StaticLoadCompletion { key, outcome } in self.scratch_completions.drain(..) {
            let Some(waiters) = self.pending_static_loads.remove(&key) else {
                continue;
            };
            if waiters.is_empty() {
                if matches!(outcome, H2StaticLoadOutcome::FallbackToSlowPath) {
                    files::invalidate_front_cache_path(key.cache_key, &key.path);
                }
                continue;
            }
            self.pending_fs_completions.push_back(PendingFsCompletion {
                key,
                outcome,
                waiters: VecDeque::from(waiters),
                front_invalidated: false,
            });
        }
        let mut applied_waiters = 0usize;
        while *waiter_budget > 0 {
            let Some(mut item) = self.pending_fs_completions.pop_front() else {
                break;
            };
            match &item.outcome {
                H2StaticLoadOutcome::Hit(hit) => {
                    while *waiter_budget > 0 {
                        let Some(waiter) = item.waiters.pop_front() else {
                            break;
                        };
                        debug_assert!(self.inflight_fs_waiters >= 1);
                        self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(1);
                        *waiter_budget -= 1;
                        applied_waiters += 1;
                        if !self
                            .meta
                            .get(waiter.slot_idx)
                            .is_some_and(|m| m.is_occupied() && m.generation == waiter.generation)
                        {
                            continue;
                        }
                        let applied = {
                            let slot = self.slots[waiter.slot_idx]
                                .as_deref_mut()
                                .expect("occupied h2 reactor slot has state");
                            let Some(pos) = slot
                                .pending_fs_streams
                                .iter()
                                .position(|p| p.stream_id == waiter.stream_id)
                            else {
                                // Stream already reset or closed while FS load was in flight.
                                continue;
                            };
                            slot.pending_fs_streams.remove(pos);
                            slot.core.emit_static_hit_on_stream(
                                waiter.stream_id,
                                hit,
                                waiter.head_only,
                                &waiter.authority,
                                now,
                            )
                        };
                        if applied {
                            self.enqueue_ready(waiter.slot_idx, false);
                        }
                    }
                }
                H2StaticLoadOutcome::FallbackToSlowPath => {
                    if !item.front_invalidated {
                        files::invalidate_front_cache_path(item.key.cache_key, &item.key.path);
                        item.front_invalidated = true;
                    }
                    let mut escalate_target: Option<usize> = None;
                    while *waiter_budget > 0 {
                        let Some(waiter) = item.waiters.pop_front() else {
                            break;
                        };
                        debug_assert!(self.inflight_fs_waiters >= 1);
                        self.inflight_fs_waiters = self.inflight_fs_waiters.saturating_sub(1);
                        *waiter_budget -= 1;
                        applied_waiters += 1;
                        if !self
                            .meta
                            .get(waiter.slot_idx)
                            .is_some_and(|m| m.is_occupied() && m.generation == waiter.generation)
                        {
                            continue;
                        }
                        let still_waiting =
                            self.slots[waiter.slot_idx].as_deref().is_some_and(|slot| {
                                slot.pending_fs_streams
                                    .iter()
                                    .any(|p| p.stream_id == waiter.stream_id)
                            });
                        if still_waiting {
                            escalate_target = Some(waiter.slot_idx);
                            break;
                        }
                    }
                    if let Some(target_idx) = escalate_target {
                        // Push remaining waiters back before `escalate_slot` so
                        // `prune_slot_static_waiters` prunes any sibling streams
                        // belonging to `target_idx` immediately.
                        if !item.waiters.is_empty() {
                            self.pending_fs_completions.push_front(item);
                        }
                        self.escalate_slot(target_idx, None, None, now);
                        continue;
                    }
                }
            }
            if !item.waiters.is_empty() {
                self.pending_fs_completions.push_front(item);
                break;
            }
        }
        applied_waiters
    }

    /// Submits or coalesces a fast validated cold/stale `serveFiles` miss onto
    /// Commit 1's shared bounded FS pool (`try_submit_fs_bg`), returning
    /// `Ok(())` when handled inside `H2Reactor` or `Err(Event::Request)` if
    /// capacity/pool limits require clean Tokio escalation.
    fn try_submit_static_miss(
        &mut self,
        slot_idx: usize,
        generation: u32,
        miss: StaticCacheMiss,
        request: Box<caph_http::fields::Request>,
        now: Instant,
    ) -> Result<(), Event> {
        let stream_id = miss.stream_id;
        if self.inflight_fs_waiters >= MAX_INFLIGHT_FS_WAITERS {
            return Err(Event::Request {
                stream: stream_id,
                request,
                end_stream: true,
            });
        }

        let cache_key = {
            let slot = self.slots[slot_idx]
                .as_deref()
                .expect("occupied h2 reactor slot has state");
            let runtime = &slot.core.runtime;
            let Some(site_cfg) = runtime.config.sites.get(miss.site) else {
                return Err(Event::Request {
                    stream: stream_id,
                    request,
                    end_stream: true,
                });
            };
            let Some(route_cfg) = site_cfg.routes.get(miss.route) else {
                return Err(Event::Request {
                    stream: stream_id,
                    request,
                    end_stream: true,
                });
            };
            if !matches!(route_cfg.handler, Handler::Files(_)) {
                return Err(Event::Request {
                    stream: stream_id,
                    request,
                    end_stream: true,
                });
            }
            files::FileCacheKey {
                instance: runtime.instance,
                generation: runtime.generation,
                site: miss.site,
                route: miss.route,
            }
        };

        let load_key = StaticLoadKey {
            cache_key,
            path: miss.path,
            accept_encoding: miss.accept_encoding,
        };
        let waiter = StaticWaiter {
            slot_idx,
            generation,
            stream_id,
            head_only: miss.head_only,
            authority: miss.authority,
        };

        if let Some((existing_key, _)) = self.pending_static_loads.get_key_value(&load_key) {
            let shared_key = Arc::clone(existing_key);
            let waiters = self
                .pending_static_loads
                .get_mut(&load_key)
                .expect("checked present");
            waiters.push(waiter);
            self.inflight_fs_waiters += 1;
            let slot = self.slots[slot_idx]
                .as_deref_mut()
                .expect("occupied h2 reactor slot has state");
            slot.pending_fs_streams.push(PendingFsStream {
                stream_id,
                request,
                load_key: shared_key,
            });
            return Ok(());
        }

        if self.pending_static_loads.len() >= MAX_INFLIGHT_FS_JOBS {
            return Err(Event::Request {
                stream: stream_id,
                request,
                end_stream: true,
            });
        }

        // Only clone route configuration when submitting a brand new FS job
        // (coalesced waiters above skip all config clones and Arc allocations).
        let (spec, encode_opt, rules_arc) = {
            let slot = self.slots[slot_idx]
                .as_deref()
                .expect("occupied h2 reactor slot has state");
            let site_cfg = &slot.core.runtime.config.sites[miss.site];
            let Handler::Files(spec) = &site_cfg.routes[miss.route].handler else {
                return Err(Event::Request {
                    stream: stream_id,
                    request,
                    end_stream: true,
                });
            };
            (
                spec.clone(),
                site_cfg.encode.clone(),
                Arc::<[caph_config::HeaderOp]>::from(site_cfg.response_headers.as_slice()),
            )
        };

        let completions = Arc::clone(&self.completions);
        let shared_key = Arc::new(load_key);
        let key_for_job = Arc::clone(&shared_key);
        let start_req = H2StaticLoadRequest {
            spec: &spec,
            key: cache_key,
            path: &shared_key.path,
            accept_encoding: shared_key.accept_encoding.as_deref(),
            encode: encode_opt.as_ref(),
            rules: &rules_arc,
        };
        match files::try_start_h2_static_load(&start_req, move |outcome| {
            completions.push(StaticLoadCompletion {
                key: key_for_job,
                outcome,
            });
        }) {
            H2StaticLoadStart::Immediate(hit) => {
                let slot = self.slots[slot_idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                let _ = slot.core.emit_static_hit_on_stream(
                    stream_id,
                    &hit,
                    waiter.head_only,
                    &waiter.authority,
                    now,
                );
                Ok(())
            }
            H2StaticLoadStart::Submitted => {
                #[cfg(test)]
                {
                    self.fs_jobs_submitted += 1;
                }
                self.pending_static_loads
                    .insert(Arc::clone(&shared_key), vec![waiter]);
                self.inflight_fs_waiters += 1;
                let slot = self.slots[slot_idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                slot.pending_fs_streams.push(PendingFsStream {
                    stream_id,
                    request,
                    load_key: shared_key,
                });
                Ok(())
            }
            H2StaticLoadStart::Fallback => Err(Event::Request {
                stream: stream_id,
                request,
                end_stream: true,
            }),
        }
    }

    /// Harvests ready epoll events into the unified FIFO `ready_queue` and
    /// drains any `eventfd` async FS completions under the drive's shared
    /// `fs_waiter_budget`.
    fn harvest_epoll_events(
        &mut self,
        ready_count: usize,
        now: Instant,
        fs_waiter_budget: &mut usize,
    ) -> bool {
        let mut saw_eventfd = false;
        let mut enqueued_any = false;
        for i in 0..ready_count {
            let ev = self.events[i];
            if ev.token() == EVENTFD_TOKEN {
                saw_eventfd = true;
                continue;
            }
            let (idx, generation) = decode_token(ev.token());
            let readable_or_hup = ev.is_readable() || ev.is_error_or_hup();
            if self
                .meta
                .get(idx)
                .is_some_and(|m| m.is_occupied() && m.generation == generation)
            {
                self.enqueue_ready(idx, readable_or_hup);
                enqueued_any = true;
            }
        }
        if saw_eventfd && self.drain_fs_completions(now, fs_waiter_budget) > 0 {
            enqueued_any = true;
        }
        enqueued_any
    }

    fn handle_write_stall(
        slot: &mut H2ConnSlot<T>,
        now: Instant,
        socket_stalled: bool,
        wrote_bytes: usize,
        progress_bytes: usize,
    ) -> StallPoll {
        let limit = if slot.core.closing {
            slot.core.idle.min(SHUTDOWN_GRACE)
        } else {
            slot.core.idle
        };
        if progress_bytes > 0 {
            let net_progress =
                slot.core
                    .take_net_progress_with(progress_bytes, wrote_bytes, true, || {
                        slot.stream.unsent_bytes().ok().map(|n| n as u32)
                    });
            if let Some(started) = slot.core.write_stall_at.take() {
                if !slot
                    .core
                    .write_watch
                    .account_progress(now.saturating_duration_since(started), net_progress)
                {
                    slot.core.mark_aborted_slow(false);
                    slot.write_deadline = None;
                    slot.abort_deadline = Some(now + ABORT_FLUSH);
                    return StallPoll::Aborted;
                }
            } else {
                slot.core.write_watch.credit_bytes(net_progress);
            }
            let wait = slot.core.write_watch.next_wait(limit);
            slot.core.write_stall_at = Some(now);
            let arm_wait = slot.core.stall_timer_wait(wait, true);
            slot.write_deadline = Some(deadline_after(now, arm_wait));
        } else if slot.core.write_stall_at.is_none() {
            let wait = slot.core.write_watch.next_wait(limit);
            slot.core.write_stall_at = Some(now);
            slot.core.stall_notsent = if !slot.core.closing && slot.core.write_watch.is_enabled() {
                match slot.stream.unsent_bytes().ok().map(|n| n as u32) {
                    Some(n) => StallNotsent::Baseline(n),
                    None => StallNotsent::Unavailable,
                }
            } else {
                StallNotsent::Unavailable
            };
            slot.write_deadline = Some(deadline_after(now, wait));
        }

        if let Some(deadline) = slot.write_deadline
            && now >= deadline
        {
            slot.write_deadline = None;
            let started = slot.core.write_stall_at.take();
            if !slot.core.closing
                && let Some(started) = started
            {
                let elapsed = now.saturating_duration_since(started);
                match slot.core.stall_notsent {
                    StallNotsent::Unsampled => {
                        if slot.core.write_watch.charge(elapsed) {
                            slot.core.stall_notsent =
                                match slot.stream.unsent_bytes().ok().map(|n| n as u32) {
                                    Some(n) => StallNotsent::Baseline(n),
                                    None => StallNotsent::Unavailable,
                                };
                            let wait = slot.core.write_watch.next_wait(limit);
                            if !wait.is_zero() {
                                slot.core.write_stall_at = Some(now);
                                slot.write_deadline = Some(deadline_after(now, wait));
                                return StallPoll::Continue;
                            }
                        }
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Baseline(baseline) => {
                        let now_notsent = slot.stream.unsent_bytes().ok().map(|n| n as u32);
                        slot.core.stall_notsent = match now_notsent {
                            Some(n) => StallNotsent::Baseline(n),
                            None => StallNotsent::Unavailable,
                        };
                        let kernel_drained =
                            now_notsent.map_or(0, |cur| baseline.saturating_sub(cur) as usize);
                        if kernel_drained > 0 {
                            slot.core.notsent_credited_bytes = slot
                                .core
                                .notsent_credited_bytes
                                .saturating_add(kernel_drained);
                            if slot
                                .core
                                .write_watch
                                .account_progress(elapsed, kernel_drained)
                            {
                                let wait = slot.core.write_watch.next_wait(limit);
                                if !wait.is_zero() {
                                    slot.core.write_stall_at = Some(now);
                                    slot.write_deadline = Some(deadline_after(now, wait));
                                    return StallPoll::Continue;
                                }
                            }
                            slot.core.mark_aborted_slow(false);
                            slot.abort_deadline = Some(now + ABORT_FLUSH);
                            return StallPoll::Aborted;
                        }
                        let _ = slot.core.write_watch.charge(elapsed);
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                    StallNotsent::Unavailable => {
                        let _ = slot.core.write_watch.charge(elapsed);
                        slot.core.mark_aborted_slow(false);
                        slot.abort_deadline = Some(now + ABORT_FLUSH);
                        return StallPoll::Aborted;
                    }
                }
            }
            if let Some(started) = started {
                let _ = slot
                    .core
                    .write_watch
                    .charge(now.saturating_duration_since(started));
            }
            if slot.core.closing {
                if socket_stalled {
                    slot.core.force_linger_abort = true;
                }
                return StallPoll::Close;
            }
            slot.core.mark_aborted_slow(false);
            slot.abort_deadline = Some(now + ABORT_FLUSH);
            return StallPoll::Aborted;
        }
        StallPoll::Continue
    }

    /// Runs ONE `64 KiB` TX quantum flush and finalizes write stall accounting,
    /// post flush `near_rekey_limit()`, clean shutdown, `rx_paused` hysteresis,
    /// and re enqueue decision. Shared identically by Phase A immediate TX and
    /// Phase B `FlushBatch` drain.
    fn flush_slot_and_finalize(
        slot: &mut H2ConnSlot<T>,
        gather_slab: &mut GatherSlab,
        was_rx_paused: bool,
        drained_bytes: usize,
        clock: BatchClock,
        tick_tx_bytes: &mut usize,
    ) -> PostSlotAction {
        let mut attempts = 0u8;
        loop {
            attempts += 1;
            let read_paused = !slot.core.conn.wants_read();
            let (wrote_bytes, out_empty, flush_pending) = match slot.stream.flush_output_quantum(
                &mut slot.core.conn,
                gather_slab,
                &mut slot.tx_credit,
                slot.core.aborted_slow,
                &mut slot.core.force_linger_abort,
            ) {
                RawFlushOutcome::Done { wrote_bytes } => {
                    if wrote_bytes > 0 {
                        *tick_tx_bytes = tick_tx_bytes.saturating_add(wrote_bytes);
                    }
                    if slot.core.force_linger_abort {
                        return PostSlotAction::Close { linger: true };
                    }
                    if slot.core.conn.is_finished()
                        && !slot.core.conn.has_buffered_output()
                        && !slot.stream.wants_write()
                    {
                        return match slot.stream.try_shutdown(gather_slab) {
                            Ok(()) => PostSlotAction::Close { linger: false },
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                let eof_deadline = if slot.core.eof {
                                    Some(slot.eof_deadline.unwrap_or_else(|| {
                                        deadline_after(
                                            clock.now,
                                            slot.core.idle.min(SHUTDOWN_GRACE),
                                        )
                                    }))
                                } else {
                                    slot.eof_deadline
                                };
                                PostSlotAction::Escalate {
                                    eof_deadline,
                                    initial_event: None,
                                }
                            }
                            Err(_) => PostSlotAction::Close {
                                linger: slot.core.aborted_slow,
                            },
                        };
                    }
                    return PostSlotAction::Close {
                        linger: slot.core.force_linger_abort,
                    };
                }
                RawFlushOutcome::Running {
                    wrote_bytes,
                    out_empty,
                    flush_pending,
                } => (wrote_bytes, out_empty, flush_pending),
            };

            if wrote_bytes > 0 {
                *tick_tx_bytes = tick_tx_bytes.saturating_add(wrote_bytes);
            }

            // A `64 KiB` quantum cap that wrote cleanly without `WouldBlock`
            // is NOT stalled (`flush_pending == false`): it simply yields to
            // the tail of `ready_queue` for round robin FIFO fairness!
            let socket_stalled = flush_pending;
            let runnable_output = !socket_stalled
                && (!out_empty || (wrote_bytes > 0 && slot.core.conn.has_runnable_output()));

            if slot.core.aborted_slow {
                if let Some(dl) = slot.abort_deadline
                    && clock.now >= dl
                {
                    slot.core.force_linger_abort = true;
                    return PostSlotAction::Close { linger: true };
                }
            } else {
                let pending_output = slot.core.conn.has_pending_output();
                let genuinely_stalled = socket_stalled || (pending_output && !runnable_output);
                let was_socket_stalled = slot.core.was_socket_stalled;
                slot.core.was_socket_stalled = socket_stalled;
                let progress_bytes = if genuinely_stalled
                    && !socket_stalled
                    && !was_socket_stalled
                    && !read_paused
                {
                    drained_bytes
                } else {
                    wrote_bytes
                };
                if !genuinely_stalled {
                    let net_progress = slot.core.take_net_progress_with(
                        progress_bytes,
                        wrote_bytes,
                        false,
                        || slot.stream.unsent_bytes().ok().map(|n| n as u32),
                    );
                    if let Some(started) = slot.core.write_stall_at.take() {
                        if !slot.core.write_watch.account_progress(
                            clock.now.saturating_duration_since(started),
                            net_progress,
                        ) {
                            slot.core.mark_aborted_slow(false);
                            slot.write_deadline = None;
                            slot.abort_deadline = Some(deadline_after(clock.now, ABORT_FLUSH));
                            if attempts < 2 {
                                continue;
                            }
                        }
                    } else if net_progress > 0 {
                        slot.core.write_watch.credit_bytes(net_progress);
                    }
                    slot.write_deadline = None;
                    if slot.core.conn.active_streams() == 0 {
                        slot.core.write_watch.reset();
                        slot.core.notsent_credited_bytes = 0;
                        slot.core.stall_notsent = StallNotsent::Unavailable;
                    }
                } else {
                    match Self::handle_write_stall(
                        slot,
                        clock.now,
                        socket_stalled,
                        wrote_bytes,
                        progress_bytes,
                    ) {
                        StallPoll::Continue => {}
                        StallPoll::Aborted => {
                            if attempts < 2 {
                                continue;
                            }
                        }
                        StallPoll::Close => {
                            return PostSlotAction::Close {
                                linger: slot.core.force_linger_abort,
                            };
                        }
                    }
                }
            }

            // Recheck `near_rekey_limit()` after flushing output so a TX burst
            // crossing the confidentiality lead window emits graceful `GOAWAY`
            // on the very same turn.
            if slot.grace_deadline.is_none()
                && !slot.core.closing
                && !slot.core.aborted_slow
                && slot.stream.near_rekey_limit()
            {
                slot.core.conn.shutdown();
                slot.grace_deadline = Some(deadline_after(clock.now, SHUTDOWN_GRACE));
                if !socket_stalled && attempts < 2 {
                    continue;
                }
            }

            if slot.core.eof {
                // Half closed peer EOF still has unsent output or active streams:
                // escalate cleanly to Tokio Driver so level triggered EPOLLRDHUP
                // never spins while draining.
                let eof_deadline = slot.eof_deadline.unwrap_or_else(|| {
                    deadline_after(clock.now, slot.core.idle.min(SHUTDOWN_GRACE))
                });
                return PostSlotAction::Escalate {
                    eof_deadline: Some(eof_deadline),
                    initial_event: None,
                };
            }

            // If TCP TX stalled while additional runnable response data is
            // queued in `conn.streams`, materialize up to the `OUTPUT_HIGH_WATER`
            // / `SINGLE_STREAM_FLUSH_BUDGET` cap so backpressure detection
            // never depends on which `64 KiB` quantum phase `EAGAIN` struck.
            if socket_stalled
                && slot.core.conn.has_runnable_output()
                && slot.core.conn.pending_output_len() < H2_REACTOR_INTAKE_CAP
            {
                slot.core.conn.flush_batched();
            }

            // Decouple `EPOLLIN` from TX backlog (NEVER escalate on backpressure!):
            // compute fresh post-TX interest, pause hysteresis, and runnable work.
            return Self::compute_post_slot_keep(slot, was_rx_paused, socket_stalled);
        }
    }

    /// Side effect free computation of post visit epoll interest, RX pause
    /// hysteresis, and FIFO requeue state from the live slot state (shared by
    /// `flush_slot_and_finalize` and the post-TX RX continuation path so post RX
    /// state transitions never commit stale `rx_paused` or `requeue` bits).
    #[inline]
    fn compute_post_slot_keep(
        slot: &H2ConnSlot<T>,
        was_rx_paused: bool,
        socket_stalled: bool,
    ) -> PostSlotAction {
        let pending_len = slot.core.conn.pending_output_len();
        let out_empty = !slot.core.conn.has_buffered_output();
        let tls_wants_write = slot.stream.wants_write();
        // Align TX backpressure pause watermark with `H2_REACTOR_INTAKE_CAP`
        // (`128 KiB`) used by `run_bounded_rx_phase_a` and resume at
        // `H2_REACTOR_INTAKE_RESUME` (`64 KiB`) for explicit hysteresis with
        // zero `[128 KiB, 192 KiB)` no progress epoll readiness loop.
        // Distinguish runnable buffered input (`buffered_input_ready`) from
        // output pressure so buffered frames and locally observable TLS EOF
        // never enter RX pause (`OutOnly`) while protocol reads are allowed
        // and pending output is below `H2_REACTOR_INTAKE_CAP` (or at or below
        // `H2_REACTOR_INTAKE_RESUME` when already paused).
        let over_pause_water = !slot.core.conn.wants_read() || pending_len >= H2_REACTOR_INTAKE_CAP;
        let below_resume_water =
            slot.core.conn.wants_read() && pending_len <= H2_REACTOR_INTAKE_RESUME;
        let next_rx_paused = if was_rx_paused {
            !below_resume_water && (socket_stalled || !out_empty || tls_wants_write)
        } else if socket_stalled {
            over_pause_water
        } else {
            false
        };

        let need_epoll_out = socket_stalled;
        let has_more_tx = !socket_stalled
            && (!out_empty || slot.core.conn.has_runnable_output() || tls_wants_write);
        // Distinguish admission closing (`core.closing` final GOAWAY) from
        // transport EOF (`core.eof`) / hard abort (`core.aborted_slow`) so
        // admitted streams continue consuming `WINDOW_UPDATE`, `RST_STREAM`,
        // and `PING` frames until finished, and treat an already consumed TLS
        // `close_notify` (`has_pending_local_eof()`) as locally readable work.
        let local_eof_ready = slot.has_pending_local_eof();
        let has_more_rx = !next_rx_paused
            && !slot.core.eof
            && !slot.core.aborted_slow
            && !slot.core.conn.is_finished()
            && slot.core.conn.wants_read()
            && (slot
                .core
                .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP)
                || ((slot.stream.has_buffered_plaintext() || local_eof_ready)
                    && pending_len < H2_REACTOR_INTAKE_CAP));
        let resumed_from_pause = was_rx_paused && !next_rx_paused;

        PostSlotAction::Keep {
            need_epoll_out,
            rx_paused: next_rx_paused,
            requeue: has_more_tx || has_more_rx || resumed_from_pause,
        }
    }

    fn apply_post_slot_action(
        &mut self,
        idx: usize,
        generation: u32,
        action: PostSlotAction,
        clock: BatchClock,
        tick_tx_bytes: &mut usize,
    ) -> bool {
        match action {
            PostSlotAction::Close { linger } => {
                self.close_slot(idx, linger);
                false
            }
            PostSlotAction::Escalate {
                eof_deadline,
                initial_event,
            } => {
                self.escalate_slot(idx, eof_deadline, initial_event, clock.now);
                false
            }
            PostSlotAction::DeferFlush { requeue_rx } => {
                // Intentional Phase A hold: never arm EPOLLOUT or write stall.
                // Phase B unconditionally drains this ticket in the same tick
                // and updates the slot's deadline in `Keep`.
                if self.meta[idx].rx_paused {
                    self.meta[idx].rx_paused = false;
                }
                if !self.update_slot_epoll_interest(idx, EpollInterest::InRdhup) {
                    self.close_slot(idx, false);
                    return false;
                }
                self.push_flush_batch(idx, generation, clock, tick_tx_bytes);
                if requeue_rx
                    && self
                        .meta
                        .get(idx)
                        .is_some_and(|m| m.is_occupied() && m.generation == generation)
                {
                    self.enqueue_ready(idx, false);
                    true
                } else {
                    false
                }
            }
            PostSlotAction::Keep {
                need_epoll_out,
                rx_paused,
                requeue,
            } => {
                self.meta[idx].rx_paused = rx_paused;
                let desired = if rx_paused {
                    EpollInterest::OutOnly
                } else if need_epoll_out {
                    EpollInterest::RwRdhup
                } else {
                    EpollInterest::InRdhup
                };
                if !self.update_slot_epoll_interest(idx, desired) {
                    self.close_slot(idx, false);
                    return false;
                }
                self.update_slot_deadline(idx);
                if requeue {
                    self.enqueue_ready(idx, false);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Pushes `(idx, generation)` into the deduplicated `FlushBatch` (absolute
    /// cap `H2_MAX_FLUSH_SLOTS = 64`), draining immediately once inserting this
    /// ticket brings the batch to `H2_FLUSH_DRAIN_THRESHOLD` (`16`) entries.
    fn push_flush_batch(
        &mut self,
        idx: usize,
        generation: u32,
        clock: BatchClock,
        tick_tx_bytes: &mut usize,
    ) {
        if !self
            .meta
            .get(idx)
            .is_some_and(|m| m.is_occupied() && m.generation == generation)
        {
            return;
        }
        if self.meta[idx].in_flush_batch {
            return;
        }
        self.meta[idx].in_flush_batch = true;
        self.flush_batch.entries.push((idx, generation));
        let drain_at = H2_FLUSH_DRAIN_THRESHOLD.min(H2_MAX_FLUSH_SLOTS);
        if self.flush_batch.len() >= drain_at {
            self.drain_flush_batch(clock, tick_tx_bytes);
        }
    }

    /// **Phase B (Unconditional):** Drains EVERY ticket in `FlushBatch` in FIFO
    /// order at the end of every tick (even if `MAX_DRIVE_WALL_TIME` triggered
    /// during Phase A!), skipping stale slots whose generation changed and
    /// reusing preallocated capacity across ticks with zero per tick allocation.
    fn drain_flush_batch(&mut self, clock: BatchClock, tick_tx_bytes: &mut usize) {
        if self.flush_batch.is_empty() {
            return;
        }
        let mut batch = std::mem::take(&mut self.flush_batch.drain_buf);
        while !self.flush_batch.is_empty() {
            batch.clear();
            std::mem::swap(&mut self.flush_batch.entries, &mut batch);
            for (idx, generation) in batch.drain(..) {
                let Some(meta) = self.meta.get_mut(idx) else {
                    #[cfg(test)]
                    {
                        self.stale_flush_skips += 1;
                    }
                    continue;
                };
                if !meta.is_occupied() || meta.generation != generation {
                    #[cfg(test)]
                    {
                        self.stale_flush_skips += 1;
                    }
                    continue;
                }
                meta.in_flush_batch = false;
                let was_rx_paused = meta.rx_paused;
                let action = {
                    let slot = self.slots[idx]
                        .as_deref_mut()
                        .expect("occupied h2 reactor slot has state");
                    if !slot.core.conn.has_buffered_output()
                        && !slot.stream.wants_write()
                        && !slot.core.conn.is_finished()
                    {
                        continue;
                    }
                    #[cfg(test)]
                    {
                        self.phase_b_flushes += 1;
                    }
                    let drained_bytes = slot.core.conn.take_direct_drained();
                    Self::flush_slot_and_finalize(
                        slot,
                        &mut self.gather_slab,
                        was_rx_paused,
                        drained_bytes,
                        clock,
                        tick_tx_bytes,
                    )
                };
                let _ = self.apply_post_slot_action(idx, generation, action, clock, tick_tx_bytes);
            }
        }
        self.flush_batch.drain_buf = batch;
    }

    fn service_slot_guarded(
        &mut self,
        idx: usize,
        generation: u32,
        clock: BatchClock,
        budget_remaining: &mut usize,
        tick_tx_bytes: &mut usize,
    ) -> bool {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.service_slot_phase_a(idx, generation, clock, budget_remaining, tick_tx_bytes)
        })) {
            Ok(requeued) => requeued,
            Err(payload) => {
                let msg = panic_payload_message(&*payload);
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Ours,
                    "h2_reactor: slot service panicked",
                    &format!("slot {idx} gen {generation}: {msg}"),
                    None,
                );
                if let Err(nested) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        drop(payload);
                    }))
                {
                    std::mem::forget(nested);
                }
                if self
                    .meta
                    .get(idx)
                    .is_some_and(|m| m.is_occupied() && m.generation == generation)
                {
                    self.close_slot(idx, false);
                }
                if self.terminal_scratch.is_none() {
                    self.terminal_scratch = Some(Box::new(TerminalRun::new()));
                }
                self.rx_input_scratch.clear();
                if self.rx_input_scratch.capacity() != H2_INPUT_DESIRED_SPARE {
                    self.rx_input_scratch = Vec::with_capacity(H2_INPUT_DESIRED_SPARE);
                }
                self.scratch_static_misses.clear();
                false
            }
        }
    }

    /// Runs bounded Phase A RX drain with the worker's `TerminalRun` scratch,
    /// `8 KiB` RX input scratch, and worker owned `WorkerRouteMemo` attached,
    /// then unconditionally releases `rx_input_scratch` (leaving `slot.core.input`
    /// at `0 B` capacity whenever fully consumed or retaining exact unconsumed
    /// suffixes `<= H2_INPUT_CAP`) and seals/detaches `TerminalRun` back to the
    /// worker. Returns `Err(())` if the transport encountered a fatal read error.
    fn run_bounded_rx_phase_a(
        slot: &mut H2ConnSlot<T>,
        terminal_scratch: &mut Option<Box<TerminalRun>>,
        rx_input_scratch: &mut Vec<u8>,
        worker_route_memo: &mut Option<Box<WorkerRouteMemo>>,
        static_misses: &mut Vec<StaticCacheMiss>,
        clock: BatchClock,
        allow_socket_read: bool,
    ) -> Result<bool, ()> {
        static_misses.clear();
        let grace_active = slot.grace_deadline.is_some();
        if let Some(scratch) = terminal_scratch.take() {
            let prev = slot.core.conn.attach_terminal_scratch(scratch);
            debug_assert!(prev.is_none());
        }
        let mut loaned_rx_scratch = if slot.core.input.is_empty() && slot.core.input.capacity() == 0
        {
            slot.core.borrow_worker_rx_scratch(rx_input_scratch)
        } else {
            false
        };

        let mut rx_bytes = 0usize;
        let mut rx_reads = 0usize;
        let mut rx_control_progress = false;
        let mut fatal_err = false;

        while rx_reads < MAX_RX_READS_PER_VISIT && rx_bytes < H2_INPUT_CAP {
            // Note: `slot.core.closing` (final GOAWAY admission closure) does
            // NOT stop reading while admitted streams remain active so peers
            // can still deliver `WINDOW_UPDATE`, `RST_STREAM`, and `PING`
            // frames needed to drain cleanly (matching `h2/mod.rs:1169..1180`).
            if !slot.core.conn.wants_read()
                || slot.core.eof
                || slot.core.aborted_slow
                || slot.core.conn.is_finished()
            {
                break;
            }
            let can_process_buffered = slot
                .core
                .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP)
                || (slot.core.buffered_has_complete_frame()
                    && slot.core.conn.pending_output_len() < H2_REACTOR_INTAKE_CAP);
            if can_process_buffered {
                slot.core.buffered_input_ready = false;
                let used = slot.core.process_input_with_grace_and_misses_capped(
                    clock.now,
                    grace_active,
                    Some(static_misses),
                    Some(worker_route_memo),
                    H2_REACTOR_INTAKE_CAP,
                );
                if used == 0 {
                    break;
                }
                if slot.core.conn.pending_output_len() >= H2_REACTOR_INTAKE_CAP
                    || slot.core.buffered_input_ready
                    || slot.core.conn.pending_output_len() >= H2_TLS_RECORD_LEN
                    || (slot.core.conn.has_buffered_output()
                        && slot.core.conn.inline_output_slice().is_none())
                {
                    break;
                }
                continue;
            }
            if slot.core.buffered_input_ready
                || slot.core.conn.pending_output_len() >= H2_REACTOR_INTAKE_CAP
            {
                break;
            }
            let local_eof_ready = slot.has_pending_local_eof();
            if !allow_socket_read && !slot.stream.has_buffered_plaintext() && !local_eof_ready {
                break;
            }
            if !loaned_rx_scratch && slot.core.input.capacity() < H2_INPUT_DESIRED_SPARE {
                loaned_rx_scratch = slot.core.borrow_worker_rx_scratch(rx_input_scratch);
            }
            let desired_spare = if loaned_rx_scratch
                && slot.core.input.capacity() == H2_INPUT_DESIRED_SPARE
                && slot.core.input.len().saturating_sub(slot.core.input_pos)
                    <= H2_RX_TAIL_DETACH_MAX
            {
                H2_INPUT_DESIRED_SPARE / 2
            } else {
                H2_INPUT_DESIRED_SPARE
            };
            let max_add = slot.core.prepare_input_for_read(desired_spare);
            if max_add == 0 && !(local_eof_ready && !slot.stream.has_buffered_plaintext()) {
                break;
            }
            rx_reads += 1;
            match slot.stream.try_read_into(&mut slot.core.input, max_add) {
                Ok(TransportRead::Bytes(n)) => {
                    rx_bytes = rx_bytes.saturating_add(n);
                    let used = slot.core.process_input_with_grace_and_misses_capped(
                        clock.now,
                        grace_active,
                        Some(static_misses),
                        Some(worker_route_memo),
                        H2_REACTOR_INTAKE_CAP,
                    );
                    if used == 0
                        || slot.core.buffered_input_ready
                        || slot.core.conn.pending_output_len() >= H2_REACTOR_INTAKE_CAP
                    {
                        break;
                    }
                    // If output already crossed 16 KiB (bulk static workload)
                    // or became segmented (`SharedDataRun` / staged TDG), stop
                    // speculative socket reads promptly so TX fires without a
                    // redundant `EAGAIN` `recvfrom`.
                    if slot.core.conn.pending_output_len() >= H2_TLS_RECORD_LEN
                        || (slot.core.conn.has_buffered_output()
                            && slot.core.conn.inline_output_slice().is_none())
                    {
                        break;
                    }
                }
                Ok(TransportRead::ControlProgress) => {
                    rx_control_progress = true;
                    if slot.stream.wants_write() {
                        break;
                    }
                }
                Ok(TransportRead::CleanEof) => {
                    slot.core.eof = true;
                    slot.core.closing = true;
                    slot.grace_deadline = None;
                    slot.eof_deadline = Some(deadline_after(
                        clock.now,
                        slot.core.idle.min(SHUTDOWN_GRACE),
                    ));
                    slot.core.trim_idle_caches();
                    slot.core.write_stall_at = None;
                    slot.core.was_socket_stalled = false;
                    slot.core.stall_notsent = StallNotsent::Unavailable;
                    slot.core.notsent_credited_bytes = 0;
                    slot.write_deadline = None;
                    slot.core.partial_frame_started = None;
                    slot.core.conn.shutdown_now();
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    break;
                }
                Err(_) => {
                    slot.core.eof = true;
                    fatal_err = true;
                    break;
                }
            }
        }

        // Unconditionally return the worker's `8 KiB` RX scratch when all bytes
        // were consumed (leaving `slot.core.input` at `0 B` capacity) or retain
        // the exact unconsumed byte suffix strictly within `H2_INPUT_CAP`.
        slot.core
            .release_worker_rx_scratch(rx_input_scratch, loaned_rx_scratch);

        // Unconditionally seal and detach the worker's `TerminalRun` scratch
        // BEFORE leaving the RX scope.
        if let Some(scratch) = slot.core.conn.detach_terminal_scratch() {
            *terminal_scratch = Some(scratch);
        }
        slot.core.conn.seal_terminal();

        if fatal_err {
            Err(())
        } else {
            Ok(rx_control_progress)
        }
    }

    /// Drains protocol events from `slot.core.conn`, handling `GoAway`,
    /// `Drained`, `Reset` (cleaning up `pending_fs_streams`), and fast
    /// validated cold/stale `serveFiles` misses asynchronously inside
    /// `H2Reactor`. Returns `Some(Event)` ONLY when a genuine slow path
    /// requires escalation to Tokio `Driver`.
    fn drain_slot_events(
        &mut self,
        idx: usize,
        generation: u32,
        clock: BatchClock,
        drained_bytes: &mut usize,
    ) -> Option<Event> {
        let mut misses = std::mem::take(&mut self.scratch_static_misses);
        let mut escalate_ev = None;
        loop {
            let ev = {
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                slot.core.conn.poll_event()
            };
            let Some(event) = ev else {
                break;
            };
            match event {
                Event::GoAway { code } => {
                    let slot = self.slots[idx]
                        .as_deref_mut()
                        .expect("occupied h2 reactor slot has state");
                    slot.core.dispatch_goaway(code);
                }
                Event::Drained { bytes, .. } => {
                    *drained_bytes = drained_bytes.saturating_add(bytes);
                }
                Event::Reset { stream, .. } => {
                    let removed_key = {
                        let slot = self.slots[idx]
                            .as_deref_mut()
                            .expect("occupied h2 reactor slot has state");
                        if let Some(pos) = slot
                            .pending_fs_streams
                            .iter()
                            .position(|p| p.stream_id == stream)
                        {
                            let pending = slot.pending_fs_streams.remove(pos);
                            slot.core.conn.app_done(stream);
                            Some(pending.load_key)
                        } else {
                            None
                        }
                    };
                    if let Some(load_key) = removed_key {
                        self.prune_single_static_waiter(idx, generation, stream, &load_key);
                    }
                }
                Event::Request {
                    stream,
                    request,
                    end_stream,
                } => {
                    if end_stream
                        && let Some(pos) = misses.iter().position(|m| m.stream_id == stream)
                    {
                        let miss = misses.remove(pos);
                        if let Err(ev) =
                            self.try_submit_static_miss(idx, generation, miss, request, clock.now)
                        {
                            escalate_ev = Some(ev);
                            break;
                        }
                    } else {
                        escalate_ev = Some(Event::Request {
                            stream,
                            request,
                            end_stream,
                        });
                        break;
                    }
                }
                other => {
                    escalate_ev = Some(other);
                    break;
                }
            }
        }
        misses.clear();
        self.scratch_static_misses = misses;
        escalate_ev
    }

    /// **Phase A:** Services one ready HTTP/2 slot (`H2_SERVICE_BUDGET = 1`).
    ///
    /// - Idle/request arrival slots (`!had_pending_tx`): attach `TerminalRun`,
    ///   drain RX to `EAGAIN` (grouping `H1..Hn, D1..Dn` via `TDG`), detach &
    ///   seal `TerminalRun`, then defer pure inline `< 16 KiB` outputs into
    ///   `FlushBatch` (Phase B) or flush bulk/segmented outputs immediately
    ///   using one `64 KiB` TX quantum.
    /// - Bulk continuation / `EPOLLOUT` slots (`had_pending_tx`): flush one
    ///   `64 KiB` TX quantum immediately (`H2_SERVICE_BUDGET = 1`) and also
    ///   service readable/buffered RX when present so `PING`, `RST_STREAM`,
    ///   and `WINDOW_UPDATE` never starve.
    fn service_slot_phase_a(
        &mut self,
        idx: usize,
        generation: u32,
        clock: BatchClock,
        budget_remaining: &mut usize,
        tick_tx_bytes: &mut usize,
    ) -> bool {
        let Some(meta) = self.meta.get_mut(idx) else {
            return false;
        };
        if !meta.is_occupied() || meta.generation != generation {
            return false;
        }
        let was_rx_paused = meta.rx_paused;
        let ev_readable_or_hup = meta.pending_readable_or_hup;
        meta.pending_readable_or_hup = false;
        let shared_shutting_down = self
            .shareds
            .get(usize::from(meta.shared_idx))
            .is_some_and(|s| s.shutting_down);

        *budget_remaining = budget_remaining.saturating_sub(1);

        let (had_pending_tx, top_up_rx_before_tx, abort_expired) = {
            let slot = self.slots[idx]
                .as_deref_mut()
                .expect("occupied h2 reactor slot has state");
            if shared_shutting_down {
                slot.core.shutting_down = true;
            }
            if slot.grace_deadline.is_none()
                && !slot.core.closing
                && !slot.core.aborted_slow
                && (slot.core.shutting_down || slot.stream.near_rekey_limit())
            {
                slot.core.conn.shutdown();
                slot.grace_deadline = Some(deadline_after(clock.now, SHUTDOWN_GRACE));
            }
            let abort_expired = slot.abort_deadline.is_some_and(|dl| clock.now >= dl);
            if abort_expired {
                slot.core.force_linger_abort = true;
            }
            let had_tx = slot.stream.wants_write()
                || slot.core.conn.has_buffered_output()
                || slot.core.conn.has_runnable_output();
            // When only a small tail (< active TX quantum) remains from a prior
            // response and more requests are already buffered/readable (with zero
            // pending TLS ciphertext and non blocked TX credits), top up
            // `conn.out` to the active quantum BEFORE flushing so uncongested
            // bulk TX fires full 16 KiB TLS records without tiny tail stub sends.
            let can_top_up = had_tx
                && !was_rx_paused
                && !slot.stream.wants_write()
                && slot.tx_credit != TxCreditState::Blocked
                && !slot.core.conn.has_runnable_output()
                && slot.core.conn.pending_output_len() < slot.tx_credit.plaintext_quantum(false)
                && (ev_readable_or_hup
                    || slot.stream.has_buffered_plaintext()
                    || slot.has_pending_local_eof()
                    || slot
                        .core
                        .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP));
            (had_tx, can_top_up, abort_expired)
        };

        if abort_expired {
            self.close_slot(idx, true);
            return false;
        }

        let mut drained_bytes = 0usize;

        if !had_pending_tx || top_up_rx_before_tx {
            // Request arrival (baseline-h2 + fresh static-h2 bursts) and sub
            // quantum tail top up path: bounded RX drain with `TerminalRun`
            // scratch attached -> TDG -> RSF Phase A defer (fresh only) or
            // immediate adaptive TX quantum.
            let allow_sock = !had_pending_tx || ev_readable_or_hup;
            let rx_res = {
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                Self::run_bounded_rx_phase_a(
                    slot,
                    &mut self.terminal_scratch,
                    &mut self.rx_input_scratch,
                    &mut self.worker_route_memo,
                    &mut self.scratch_static_misses,
                    clock,
                    allow_sock,
                )
            };
            if rx_res.is_err() {
                self.scratch_static_misses.clear();
                self.close_slot(idx, false);
                return false;
            }

            if let Some(ev) = self.drain_slot_events(idx, generation, clock, &mut drained_bytes) {
                self.escalate_slot(idx, None, Some(ev), clock.now);
                return false;
            }

            let action = {
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                if slot.core.conn.has_runnable_output() {
                    slot.core.conn.flush_batched();
                }
                if !slot.core.pending_altsvc_origins.is_empty() {
                    slot.core.flush_pending_altsvc();
                }
                drained_bytes = drained_bytes.saturating_add(slot.core.conn.take_direct_drained());

                let pending_len = slot.core.conn.pending_output_len();
                let can_defer_flush = pending_len > 0
                    && pending_len < H2_TLS_RECORD_LEN
                    && slot.core.conn.inline_output_slice().is_some()
                    && !slot.stream.wants_write()
                    && slot.tx_credit != TxCreditState::Blocked
                    && !slot.core.closing
                    && !slot.core.aborted_slow
                    && !slot.core.eof
                    && !slot.core.shutting_down
                    && slot.grace_deadline.is_none()
                    && !slot.core.conn.is_finished()
                    && !slot.core.conn.has_runnable_output()
                    && !slot.stream.near_rekey_limit();

                if can_defer_flush {
                    let requeue_rx = slot.core.conn.wants_read()
                        && (slot
                            .core
                            .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP)
                            || slot.stream.has_buffered_plaintext()
                            || slot.has_pending_local_eof());
                    PostSlotAction::DeferFlush { requeue_rx }
                } else {
                    Self::flush_slot_and_finalize(
                        slot,
                        &mut self.gather_slab,
                        was_rx_paused,
                        drained_bytes,
                        clock,
                        tick_tx_bytes,
                    )
                }
            };
            return self.apply_post_slot_action(idx, generation, action, clock, tick_tx_bytes);
        }

        // Bulk TX continuation / EPOLLOUT path (`H2_SERVICE_BUDGET = 1`):
        // materialize runnable output if needed, flush ONE `64 KiB` TX quantum
        // immediately, and service readable/control RX when stalled or newly
        // readable so `PING`, `RST_STREAM`, and `WINDOW_UPDATE` never starve.
        {
            let slot = self.slots[idx]
                .as_deref_mut()
                .expect("occupied h2 reactor slot has state");
            if slot.core.conn.has_runnable_output()
                && slot.core.conn.pending_output_len() < H2_TLS_PLAINTEXT_BATCH
            {
                slot.core.conn.flush_batched();
            }
            if !slot.core.pending_altsvc_origins.is_empty() {
                slot.core.flush_pending_altsvc();
            }
            drained_bytes = drained_bytes.saturating_add(slot.core.conn.take_direct_drained());
        }

        let mut action = {
            let slot = self.slots[idx]
                .as_deref_mut()
                .expect("occupied h2 reactor slot has state");
            Self::flush_slot_and_finalize(
                slot,
                &mut self.gather_slab,
                was_rx_paused,
                drained_bytes,
                clock,
                tick_tx_bytes,
            )
        };

        if let PostSlotAction::Keep {
            need_epoll_out,
            rx_paused,
            ..
        } = action
        {
            let (should_rx, allow_socket_read) = if rx_paused {
                (false, false)
            } else {
                let slot = self.slots[idx]
                    .as_deref()
                    .expect("occupied h2 reactor slot has state");
                let can_rx = slot.core.conn.wants_read()
                    && !slot.core.eof
                    && !slot.core.aborted_slow
                    && !slot.core.conn.is_finished();
                if !can_rx {
                    (false, false)
                } else {
                    let socket_ready = ev_readable_or_hup || (was_rx_paused && !rx_paused);
                    let local_eof_ready = slot.has_pending_local_eof();
                    let local_ready = slot.stream.has_buffered_plaintext()
                        || local_eof_ready
                        || slot
                            .core
                            .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP);
                    if need_epoll_out {
                        (socket_ready || local_ready, socket_ready)
                    } else {
                        // Only read on newly readable socket (e.g. RST_STREAM/PING/WINDOW_UPDATE)
                        // or an already consumed TLS `close_notify`; queued buffered requests
                        // wait for the next FIFO turn's RX+TX pass instead of refilling `conn.out`
                        // unflushed.
                        (socket_ready || local_eof_ready, socket_ready)
                    }
                }
            };
            if should_rx {
                let rx_res = {
                    let slot = self.slots[idx]
                        .as_deref_mut()
                        .expect("occupied h2 reactor slot has state");
                    Self::run_bounded_rx_phase_a(
                        slot,
                        &mut self.terminal_scratch,
                        &mut self.rx_input_scratch,
                        &mut self.worker_route_memo,
                        &mut self.scratch_static_misses,
                        clock,
                        allow_socket_read,
                    )
                };
                if rx_res.is_err() {
                    self.scratch_static_misses.clear();
                    self.close_slot(idx, false);
                    return false;
                }
                if let Some(ev) = self.drain_slot_events(idx, generation, clock, &mut drained_bytes)
                {
                    self.escalate_slot(idx, None, Some(ev), clock.now);
                    return false;
                }
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");
                if slot.core.eof || slot.core.aborted_slow || slot.core.conn.is_finished() {
                    action = Self::flush_slot_and_finalize(
                        slot,
                        &mut self.gather_slab,
                        rx_paused,
                        drained_bytes,
                        clock,
                        tick_tx_bytes,
                    );
                } else {
                    let pending_len = slot.core.conn.pending_output_len();
                    let defer_small = !need_epoll_out
                        && !slot.core.closing
                        && !slot.core.shutting_down
                        && slot.grace_deadline.is_none()
                        && pending_len > 0
                        && pending_len < H2_TLS_RECORD_LEN
                        && slot.core.conn.inline_output_slice().is_some()
                        && !slot.stream.wants_write()
                        && slot.tx_credit != TxCreditState::Blocked
                        && !slot.core.conn.has_runnable_output();
                    if defer_small {
                        let requeue_rx = slot.core.conn.wants_read()
                            && (slot
                                .core
                                .can_process_buffered_input_below(H2_REACTOR_INTAKE_CAP)
                                || slot.stream.has_buffered_plaintext()
                                || slot.has_pending_local_eof());
                        action = PostSlotAction::DeferFlush { requeue_rx };
                    } else {
                        // Recompute pause hysteresis, epoll interest, and
                        // runnable work from the FRESH post-RX slot state
                        // (distinguishing locally queued TLS control ciphertext
                        // from a socket already demonstrated to be blocked).
                        action = Self::compute_post_slot_keep(slot, rx_paused, need_epoll_out);
                    }
                }
            }
        }

        self.apply_post_slot_action(idx, generation, action, clock, tick_tx_bytes)
    }

    fn sweep_deadlines(
        &mut self,
        clock: BatchClock,
        drive_start: Instant,
        budget_remaining: &mut usize,
        wall_hit: &mut bool,
        tick_tx_bytes: &mut usize,
    ) {
        let mut earliest = u64::MAX;
        for idx in 0..self.meta.len() {
            if !self.meta[idx].is_occupied() {
                continue;
            }
            if clock.now_ms < self.meta[idx].next_deadline_ms {
                earliest = earliest.min(self.meta[idx].next_deadline_ms);
                continue;
            }
            let generation = self.meta[idx].generation;
            let mut close_linger: Option<bool> = None;
            let mut need_service = false;
            {
                let slot = self.slots[idx]
                    .as_deref_mut()
                    .expect("occupied h2 reactor slot has state");

                if let Some(dl) = slot.abort_deadline
                    && clock.now >= dl
                {
                    slot.core.force_linger_abort = true;
                    close_linger = Some(true);
                } else {
                    if let Some(hdr_dl) = slot.core.next_header_deadline()
                        && clock.now >= hdr_dl
                    {
                        let already_failed = slot
                            .core
                            .conn
                            .expire_continuation(clock.now, slot.core.read_header);
                        slot.core.mark_aborted_slow(already_failed);
                        slot.write_deadline = None;
                        slot.abort_deadline = Some(deadline_after(clock.now, ABORT_FLUSH));
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && let Some(wd) = slot.write_deadline
                        && clock.now >= wd
                    {
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && !slot.core.closing
                        && let Some(gd) = slot.grace_deadline
                        && clock.now >= gd
                    {
                        slot.core.closing = true;
                        slot.core.write_stall_at = None;
                        slot.core.was_socket_stalled = false;
                        slot.core.stall_notsent = StallNotsent::Unavailable;
                        slot.core.notsent_credited_bytes = 0;
                        slot.write_deadline = None;
                        slot.grace_deadline = None;
                        slot.core.conn.shutdown_now();
                        need_service = true;
                    }
                    if !slot.core.aborted_slow
                        && !slot.core.closing
                        && slot.core.conn.active_streams() == 0
                        && let Some(last) = slot.core.last_fast_activity
                    {
                        let idle_dl = deadline_after(last, slot.core.idle);
                        if clock.now >= idle_dl {
                            slot.core.trim_idle_caches();
                            slot.core.closing = true;
                            slot.core.write_stall_at = None;
                            slot.core.was_socket_stalled = false;
                            slot.core.stall_notsent = StallNotsent::Unavailable;
                            slot.core.notsent_credited_bytes = 0;
                            slot.write_deadline = None;
                            slot.grace_deadline = None;
                            slot.core.conn.shutdown_now();
                            need_service = true;
                        } else {
                            let trim_delay = slot.core.idle_cache_trim_delay();
                            let output_idle = !slot.core.conn.has_buffered_output()
                                && !slot.core.conn.has_pending_output();
                            if output_idle
                                && slot.core.has_trimmable_caches()
                                && !trim_delay.is_zero()
                                && clock.now >= deadline_after(last, trim_delay)
                            {
                                slot.core.trim_idle_caches();
                            }
                        }
                    }
                }
            }
            if let Some(linger) = close_linger {
                if *budget_remaining > 0 && !*wall_hit {
                    *budget_remaining = budget_remaining.saturating_sub(1);
                    self.close_slot(idx, linger);
                    if drive_start.elapsed() >= self.max_drive_wall_time {
                        *wall_hit = true;
                    }
                } else {
                    self.update_slot_deadline(idx);
                    self.enqueue_ready(idx, false);
                    earliest = earliest.min(self.meta[idx].next_deadline_ms);
                }
                continue;
            }
            if need_service {
                if *budget_remaining > 0 && !*wall_hit {
                    let _ = self.service_slot_guarded(
                        idx,
                        generation,
                        clock,
                        budget_remaining,
                        tick_tx_bytes,
                    );
                    if drive_start.elapsed() >= self.max_drive_wall_time {
                        *wall_hit = true;
                    }
                    if self.meta.get(idx).is_some_and(H2SlotMeta::is_occupied) {
                        earliest = earliest.min(self.meta[idx].next_deadline_ms);
                    }
                } else {
                    self.update_slot_deadline(idx);
                    self.enqueue_ready(idx, false);
                    earliest = earliest.min(self.meta[idx].next_deadline_ms);
                }
            } else {
                self.update_slot_deadline(idx);
                earliest = earliest.min(self.meta[idx].next_deadline_ms);
            }
        }
        self.earliest_deadline_ms = earliest;
    }

    /// Drives one bounded batch of active HTTP/2 connections inside
    /// `run_worker_accept_root`. Returns `true` when more reactor work remains
    /// and the caller should schedule another poll.
    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        mut timer: Pin<&mut tokio::time::Sleep>,
        timer_armed: &mut Option<tokio::time::Instant>,
        _no_accept_or_timer_due: bool,
    ) -> bool {
        let has_pending_enroll = {
            let mut ing = self.ingress.borrow_mut();
            ing.register_waker(cx.waker());
            !ing.pending.is_empty()
        };
        if self.live_count == 0
            && !has_pending_enroll
            && !self.completions.has_pending()
            && self.pending_fs_completions.is_empty()
        {
            self.ready_queue.clear();
            self.flush_batch.clear();
            *timer_armed = None;
            return false;
        }

        let mut clock = BatchClock::capture(self.epoch);
        let drive_start = clock.now;
        // Single shared completion waiter budget enforced across EVERY
        // `drain_fs_completions` and `harvest_epoll_events` call in this drive.
        let mut fs_waiter_budget = MAX_FS_COMPLETION_WAITERS_PER_DRIVE;
        let newly_enrolled = if has_pending_enroll {
            self.enroll_pending(clock.now)
        } else {
            0
        };

        // Drain completed async static file FS jobs in bounded waiter slices
        // before servicing slots.
        if self.completions.has_pending() || !self.pending_fs_completions.is_empty() {
            let _ = self.drain_fs_completions(clock.now, &mut fs_waiter_budget);
        }

        if self.live_count == 0 {
            self.ready_queue.clear();
            self.flush_batch.clear();
            self.discard_pending_fs_completions();
            *timer_armed = None;
            return !self.ingress.borrow().pending.is_empty();
        }

        let any_shutting_down = self.refresh_shareds(cx);
        let mut budget_remaining = MAX_SLOTS_PER_DRIVE;
        let mut tick_tx_bytes = 0usize;
        let mut more_work = false;
        let mut wall_hit = false;

        if any_shutting_down {
            for idx in 0..self.meta.len() {
                if !self.meta[idx].is_occupied() {
                    continue;
                }
                let shared_idx = usize::from(self.meta[idx].shared_idx);
                if self
                    .shareds
                    .get(shared_idx)
                    .is_some_and(|s| s.shutting_down)
                    && self.slots[idx]
                        .as_deref()
                        .is_some_and(|s| !s.core.shutting_down)
                {
                    self.enqueue_ready(idx, false);
                }
            }
        }

        // 1. Harvest epoll events (sockets + `eventfd`) into unified FIFO `ready_queue`
        //    so newly ready sockets rotate fairly alongside returning bulk slots.
        if let Some(retry_at) = self.epoll_retry_at_ms
            && clock.now_ms >= retry_at
        {
            self.epoll_retry_at_ms = None;
        }
        let epoll_backed_off = self.epoll_retry_at_ms.is_some();
        let mut async_fd_armed = false;
        if self.live_count > 0 && !epoll_backed_off {
            if newly_enrolled > 0 || !self.ready_queue.is_empty() {
                match self.epoll_wait_zero() {
                    Ok(n) if n > 0 => {
                        self.epoll_err_streak = 0;
                        self.epoll_retry_at_ms = None;
                        let _ = self.harvest_epoll_events(n, clock.now, &mut fs_waiter_budget);
                    }
                    Ok(_) => {
                        self.epoll_err_streak = 0;
                        self.epoll_retry_at_ms = None;
                    }
                    Err(e) => {
                        caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                        self.record_epoll_err(clock, &mut more_work);
                    }
                }
            } else {
                let mut zero_spins = 0u8;
                let ready_count = loop {
                    match self.epoll_fd.poll_read_ready(cx) {
                        Poll::Pending => {
                            self.epoll_err_streak = 0;
                            self.epoll_retry_at_ms = None;
                            async_fd_armed = true;
                            break 0;
                        }
                        Poll::Ready(Ok(mut guard)) => {
                            match Self::wait_zero_retry_eintr(
                                self.epoll_fd.get_ref(),
                                &mut self.events[..],
                            ) {
                                Ok(0) => {
                                    self.epoll_err_streak = 0;
                                    self.epoll_retry_at_ms = None;
                                    guard.clear_ready();
                                    zero_spins += 1;
                                    if zero_spins >= 4 {
                                        more_work = true;
                                        break 0;
                                    }
                                    continue;
                                }
                                Ok(n) => {
                                    self.epoll_err_streak = 0;
                                    self.epoll_retry_at_ms = None;
                                    break n;
                                }
                                Err(e) => {
                                    drop(guard);
                                    caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                                    self.record_epoll_err(clock, &mut more_work);
                                    break 0;
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            caph_obs::warn!("h2 reactor AsyncFd readiness failed: {e}");
                            self.record_epoll_err(clock, &mut more_work);
                            break 0;
                        }
                    }
                };
                if ready_count > 0 {
                    let _ =
                        self.harvest_epoll_events(ready_count, clock.now, &mut fs_waiter_budget);
                }
            }
        }

        // 2. Phase A + intermediate Phase B: Drain unified deduplicated FIFO
        //    `ready_queue` across up to `MAX_PRODUCTIVE_ROUNDS` sub rounds under
        //    the shared `MAX_SLOTS_PER_DRIVE` and `MAX_DRIVE_WALL_TIME` budgets.
        let mut cheap_since_wall_check = 0usize;
        for round in 0..MAX_PRODUCTIVE_ROUNDS {
            let round_len = self.ready_queue.len().min(budget_remaining);
            if round_len == 0 || wall_hit {
                break;
            }
            let before_round_tx = tick_tx_bytes;
            for _ in 0..round_len {
                if budget_remaining == 0 || wall_hit {
                    break;
                }
                let Some((idx, generation)) = self.pop_ready() else {
                    break;
                };
                let before_slot_tx = tick_tx_bytes;
                let _ = self.service_slot_guarded(
                    idx,
                    generation,
                    clock,
                    &mut budget_remaining,
                    &mut tick_tx_bytes,
                );
                let slot_tx = tick_tx_bytes.saturating_sub(before_slot_tx);
                cheap_since_wall_check += 1;
                if self.max_drive_wall_time.is_zero()
                    || slot_tx >= H2_TLS_RECORD_LEN
                    || cheap_since_wall_check >= WALL_CHECK_STRIDE
                {
                    cheap_since_wall_check = 0;
                    if drive_start.elapsed() >= self.max_drive_wall_time {
                        wall_hit = true;
                    }
                }
            }
            // Phase B (UNCONDITIONAL): Drain EVERY entry in `FlushBatch` after
            // each sub round (even if `MAX_DRIVE_WALL_TIME` triggered!).
            self.drain_flush_batch(clock, &mut tick_tx_bytes);
            if round + 1 < MAX_PRODUCTIVE_ROUNDS {
                if tick_tx_bytes == before_round_tx
                    || budget_remaining == 0
                    || wall_hit
                    || self.ready_queue.is_empty()
                {
                    break;
                }
                if drive_start.elapsed() >= self.max_drive_wall_time {
                    wall_hit = true;
                    break;
                }
                if !epoll_backed_off
                    && let Ok(n) = self.epoll_wait_zero()
                    && n > 0
                {
                    let _ = self.harvest_epoll_events(n, clock.now, &mut fs_waiter_budget);
                }
            }
        }

        // 3. Phase B safety net (UNCONDITIONAL): guarantee `FlushBatch` is empty.
        self.drain_flush_batch(clock, &mut tick_tx_bytes);

        // 4. Worker local lazy deadline sweep (header, idle, cache trim, write
        //    stall, abort flush, and graceful GOAWAY deadlines).
        let timer_fired = timer_armed.is_some() && timer.as_mut().poll(cx).is_ready();
        if timer_fired {
            *timer_armed = None;
            clock = BatchClock::capture(self.epoch);
        }
        if self.live_count > 0 && (timer_fired || clock.now_ms >= self.earliest_deadline_ms) {
            self.sweep_deadlines(
                clock,
                drive_start,
                &mut budget_remaining,
                &mut wall_hit,
                &mut tick_tx_bytes,
            );
            // Unconditionally drain any Phase A deferrals created by deadline sweeps.
            self.drain_flush_batch(clock, &mut tick_tx_bytes);
        }
        if let Some(retry_at) = self.epoll_retry_at_ms
            && self.live_count > 0
        {
            if clock.now_ms >= retry_at {
                more_work = true;
            } else if retry_at < self.earliest_deadline_ms {
                self.earliest_deadline_ms = retry_at;
            }
        }

        // 5. Before sleeping (`!more_work`), ensure Tokio `AsyncFd` has a fresh
        //    registered waker after observing `epoll_wait(0) == 0` (`no_lost_wakeup`).
        if self.live_count > 0
            && (!self.ready_queue.is_empty() || !self.pending_fs_completions.is_empty())
        {
            more_work = true;
        }
        if self.completions.has_pending() {
            more_work = true;
        }
        if self.live_count > 0 && !more_work && !async_fd_armed && self.epoll_retry_at_ms.is_none()
        {
            let mut zero_spins = 0u8;
            let mut empty_harvests = 0u8;
            loop {
                match self.epoll_fd.poll_read_ready(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(mut guard)) => {
                        match Self::wait_zero_retry_eintr(
                            self.epoll_fd.get_ref(),
                            &mut self.events[..],
                        ) {
                            Ok(0) => {
                                self.epoll_err_streak = 0;
                                self.epoll_retry_at_ms = None;
                                guard.clear_ready();
                                zero_spins += 1;
                                if zero_spins >= 4 {
                                    more_work = true;
                                    break;
                                }
                            }
                            Ok(n) => {
                                self.epoll_err_streak = 0;
                                self.epoll_retry_at_ms = None;
                                drop(guard);
                                if self.harvest_epoll_events(n, clock.now, &mut fs_waiter_budget) {
                                    more_work = true;
                                    break;
                                }
                                // NEVER return `more_work == false` after
                                // dropping `guard` without clearing readiness:
                                // if `harvest_epoll_events` returned `false`
                                // (e.g. spurious `eventfd` wakeup or stale
                                // token), keep looping so `wait_zero` drains to
                                // `Ok(0)` -> `guard.clear_ready()` ->
                                // `poll_read_ready(cx)` registers `cx.waker()`.
                                if self.live_count == 0 {
                                    break;
                                }
                                if !self.ready_queue.is_empty()
                                    || !self.pending_fs_completions.is_empty()
                                    || self.completions.has_pending()
                                {
                                    more_work = true;
                                    break;
                                }
                                empty_harvests += 1;
                                if empty_harvests >= 4 {
                                    more_work = true;
                                    break;
                                }
                            }
                            Err(e) => {
                                drop(guard);
                                caph_obs::warn!("h2 reactor epoll_wait failed: {e}");
                                self.record_epoll_err(clock, &mut more_work);
                                break;
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        caph_obs::warn!("h2 reactor AsyncFd readiness failed: {e}");
                        self.record_epoll_err(clock, &mut more_work);
                        break;
                    }
                }
            }
        }

        // 6. Arm one lazy worker timer for the earliest deadline.
        if self.live_count > 0 && self.earliest_deadline_ms < u64::MAX {
            let due = tokio::time::Instant::from_std(deadline_after(
                self.epoch,
                Duration::from_millis(self.earliest_deadline_ms),
            ));
            let need_reset = match *timer_armed {
                None => true,
                Some(armed) => due < armed,
            };
            if need_reset {
                timer.as_mut().reset(due);
                *timer_armed = Some(due);
                if timer.as_mut().poll(cx).is_ready() {
                    *timer_armed = None;
                    more_work = true;
                }
            }
        } else {
            *timer_armed = None;
        }

        debug_assert!(self.flush_batch.is_empty());
        debug_assert!(self.terminal_scratch.is_some());
        debug_assert!(self.rx_input_scratch.is_empty());

        if self.live_count > 0
            && (!self.ready_queue.is_empty() || !self.pending_fs_completions.is_empty())
        {
            more_work = true;
        }
        if self.live_count == 0 {
            self.discard_pending_fs_completions();
            more_work = false;
        }
        if !self.ingress.borrow().pending.is_empty() || self.completions.has_pending() {
            more_work = true;
        }
        more_work
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        os::fd::AsRawFd,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::Poll,
        time::{Duration, Instant},
    };

    use caph_http::{
        h2::{
            PREFACE,
            frame::{self, HEADER_LEN},
            setting,
        },
        hpack::{Decoder, Encoder, FieldList},
        io::{read_buf, write_all},
    };
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        admission::Caps,
        module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
        runtime::Shared,
    };

    type TxLog = Arc<Mutex<Vec<(usize, usize)>>>;

    struct LoopbackMockTransport {
        io: std::net::TcpStream,
        written_to_io: usize,
        near_rekey: Arc<AtomicBool>,
        local_peer_closed: Arc<AtomicBool>,
        flip_rekey_after_written: Option<usize>,
        total_written: usize,
        block_writes_remaining: Arc<AtomicUsize>,
        block_shutdown_remaining: Arc<AtomicUsize>,
        max_write_chunk: Option<usize>,
        pending_control: bool,
        tx_log: Option<TxLog>,
        log_id: usize,
        captured_deadlines: Option<Arc<Mutex<Option<EscalatedDeadlines>>>>,
    }

    impl LoopbackMockTransport {
        fn new(io: std::net::TcpStream) -> Self {
            Self {
                io,
                written_to_io: 0,
                near_rekey: Arc::new(AtomicBool::new(false)),
                local_peer_closed: Arc::new(AtomicBool::new(false)),
                flip_rekey_after_written: None,
                total_written: 0,
                block_writes_remaining: Arc::new(AtomicUsize::new(0)),
                block_shutdown_remaining: Arc::new(AtomicUsize::new(0)),
                max_write_chunk: None,
                pending_control: false,
                tx_log: None,
                log_id: 0,
                captured_deadlines: None,
            }
        }

        fn write_vectored_mock(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            if self
                .block_writes_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = if let Some(cap) = self.max_write_chunk {
                let mut sent = 0usize;
                for slice in bufs {
                    if slice.is_empty() {
                        continue;
                    }
                    let take = slice.len().min(cap);
                    sent = caph_sys::send_nonblocking(self.io.as_raw_fd(), &slice[..take])?;
                    break;
                }
                sent
            } else {
                caph_sys::ktls::send_vectored_nonblocking(self.io.as_raw_fd(), bufs)?
            };
            self.written_to_io = self.written_to_io.saturating_add(n);
            self.total_written = self.total_written.saturating_add(n);
            if let Some(log) = &self.tx_log
                && n > 0
            {
                log.lock().unwrap().push((self.log_id, n));
            }
            if let Some(threshold) = self.flip_rekey_after_written
                && self.total_written >= threshold
            {
                self.near_rekey.store(true, Ordering::Release);
            }
            Ok(n)
        }
        fn take_written_bytes(&mut self) -> usize {
            std::mem::take(&mut self.written_to_io)
        }
    }

    impl H2ReactorTransport for LoopbackMockTransport {
        fn as_raw_fd(&self) -> RawFd {
            self.io.as_raw_fd()
        }

        fn has_buffered_plaintext(&self) -> bool {
            false
        }

        fn peer_closed(&self) -> bool {
            self.local_peer_closed.load(Ordering::Acquire)
        }

        fn wants_write(&self) -> bool {
            self.pending_control
        }

        fn near_rekey_limit(&self) -> bool {
            self.near_rekey.load(Ordering::Acquire)
        }

        fn unsent_bytes(&self) -> io::Result<usize> {
            caph_sys::tcp_notsent_bytes(self.io.as_raw_fd()).map(|n| n as usize)
        }

        fn try_read_into(
            &mut self,
            dst: &mut Vec<u8>,
            max_len: usize,
        ) -> io::Result<TransportRead> {
            if self.local_peer_closed.load(Ordering::Acquire) {
                return Ok(TransportRead::CleanEof);
            }
            if max_len == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            debug_assert!(dst.capacity() - dst.len() >= max_len);
            loop {
                match caph_sys::recv_spare(self.io.as_raw_fd(), dst) {
                    Ok(0) => return Ok(TransportRead::CleanEof),
                    Ok(n) => return Ok(TransportRead::Bytes(n)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }

        fn flush_output_quantum(
            &mut self,
            conn: &mut Connection,
            _gather_slab: &mut GatherSlab,
            tx_credit: &mut TxCreditState,
            aborted_slow: bool,
            force_linger_abort: &mut bool,
        ) -> RawFlushOutcome {
            conn.seal_terminal();
            let mut wrote_bytes = self.take_written_bytes();
            if self.pending_control {
                if self
                    .block_writes_remaining
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    tx_credit.on_drain_existing(true, true);
                    return RawFlushOutcome::Running {
                        wrote_bytes,
                        out_empty: !conn.has_buffered_output(),
                        flush_pending: true,
                    };
                }
                self.pending_control = false;
                tx_credit.on_drain_existing(false, false);
            }
            let mut flush_pending = false;
            let mut sent_quantum = 0usize;
            if conn.has_buffered_output() {
                let quantum = tx_credit.enter_stage_phase();
                while conn.has_buffered_output() && sent_quantum < quantum {
                    let room = quantum - sent_quantum;
                    let write_res = if let Some(inline) = conn.inline_output_slice() {
                        let take = inline.len().min(room);
                        self.write_vectored_mock(&[IoSlice::new(&inline[..take])])
                    } else {
                        let mut slices = [IoSlice::new(&[]); KTLS_OUTPUT_IOV_LIMIT];
                        let (count, _offered) = conn.fill_output_slices_capped(&mut slices, room);
                        if count == 0 {
                            break;
                        }
                        self.write_vectored_mock(&slices[..count])
                    };
                    match write_res {
                        Ok(0) => {
                            wrote_bytes += self.take_written_bytes();
                            if aborted_slow {
                                *force_linger_abort = true;
                            }
                            return RawFlushOutcome::Done { wrote_bytes };
                        }
                        Ok(n) => {
                            conn.advance_output(n);
                            sent_quantum += n;
                            let io_bytes = self.take_written_bytes();
                            wrote_bytes += io_bytes.max(n);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            wrote_bytes += self.take_written_bytes();
                            flush_pending = true;
                            break;
                        }
                        Err(_) => {
                            wrote_bytes += self.take_written_bytes();
                            if aborted_slow {
                                *force_linger_abort = true;
                            }
                            return RawFlushOutcome::Done { wrote_bytes };
                        }
                    }
                }
            }
            tx_credit.on_flush_result(sent_quantum, self.pending_control, flush_pending);
            let out_empty = !conn.has_buffered_output();
            if out_empty && !flush_pending && !self.pending_control && conn.is_finished() {
                return RawFlushOutcome::Done { wrote_bytes };
            }
            RawFlushOutcome::Running {
                wrote_bytes,
                out_empty,
                flush_pending,
            }
        }

        fn try_shutdown(&mut self, _gather_slab: &mut GatherSlab) -> io::Result<()> {
            if self
                .block_shutdown_remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.io.shutdown(std::net::Shutdown::Write)
        }

        fn escalate_to_tokio(
            self,
            core: H2ConnCore,
            admitted: Admitted,
            conn_guard: ConnGuard,
            deadlines: EscalatedDeadlines,
            initial_events: Vec<Event>,
        ) {
            debug_assert_eq!(core.conn.terminal_pending_len(), 0);
            if let Some(slot) = &self.captured_deadlines {
                *slot.lock().unwrap() = Some(deadlines);
            }
            if let Ok(tcp) = TcpStream::from_std(self.io) {
                tokio::spawn(super::super::serve_escalated(
                    core,
                    tcp,
                    admitted,
                    conn_guard,
                    deadlines,
                    initial_events,
                ));
            }
        }
    }

    struct FastMod {
        calls: Arc<AtomicUsize>,
        body: Vec<u8>,
    }

    impl Module for FastMod {
        fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            resp.set_body(&self.body);
        }
    }

    fn make_shared(caphfile: &str, calls: Arc<AtomicUsize>, body: Vec<u8>) -> Arc<Shared> {
        let mut reg = ModuleRegistry::new();
        reg.register("fast", Arc::new(FastMod { calls, body }));
        let cfg = caph_config::load_str("Caphfile", caphfile, &|_| None).unwrap();
        Shared::new_with_modules(cfg, reg).unwrap()
    }

    async fn tcp_pair() -> (TcpStream, std::net::TcpStream, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        (client, server.into_std().unwrap(), peer)
    }

    fn make_enrolled<T>(
        shared: &Arc<Shared>,
        transport: T,
        peer: SocketAddr,
        tls: bool,
        sni: Option<String>,
    ) -> EnrolledH2Conn<T> {
        let caps = Caps {
            total: 512,
            per_client: None,
        };
        let admitted = shared.admission.admit(peer.ip(), caps, false).unwrap();
        let conn_guard = ConnGuard::new(Arc::clone(shared));
        let info = ConnInfo::new(peer, 8443, tls, sni).with_local_port(8443);
        EnrolledH2Conn {
            stream: transport,
            shared: Arc::clone(shared),
            info,
            admitted,
            conn_guard,
        }
    }

    fn make_enrolled_mock(
        shared: &Arc<Shared>,
        transport: LoopbackMockTransport,
        peer: SocketAddr,
    ) -> EnrolledH2Conn<LoopbackMockTransport> {
        make_enrolled(shared, transport, peer, false, None)
    }

    fn encode_get_request(enc: &mut Encoder, sid: u32, path: &[u8]) -> Vec<u8> {
        encode_get_request_host(enc, sid, b"http", b"localhost:8443", path)
    }

    fn encode_get_request_host(
        enc: &mut Encoder,
        sid: u32,
        scheme: &[u8],
        authority: &[u8],
        path: &[u8],
    ) -> Vec<u8> {
        let mut block = Vec::new();
        enc.encode(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", scheme),
                (b":authority", authority),
                (b":path", path),
            ]
            .into_iter(),
            &mut block,
        );
        let mut out = Vec::new();
        frame::headers(&mut out, sid, &block, true, 16_384);
        out
    }

    fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        while bytes.len() >= HEADER_LEN {
            let hdr = frame::FrameHeader::parse(bytes[..HEADER_LEN].try_into().unwrap());
            let total = HEADER_LEN + hdr.length as usize;
            if bytes.len() < total {
                break;
            }
            out.push((
                hdr.kind,
                hdr.flags,
                hdr.stream,
                bytes[HEADER_LEN..total].to_vec(),
            ));
            bytes = &bytes[total..];
        }
        out
    }

    async fn drive_once<T: H2ReactorTransport>(
        reactor: &mut H2ReactorCore<T>,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed: &mut Option<tokio::time::Instant>,
        no_accept_or_timer_due: bool,
    ) -> bool {
        std::future::poll_fn(|cx| {
            Poll::Ready(reactor.poll_drive(cx, timer.as_mut(), armed, no_accept_or_timer_due))
        })
        .await
    }

    async fn rustls_h2_pair(
        host: &str,
    ) -> (caph_tls::ClientTls<TcpStream>, RawRustlsStream, SocketAddr) {
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };

        let issued =
            caph_tls::selfsigned::generate(&[host], Duration::from_secs(3600), &[]).unwrap();
        let cert_chain = vec![CertificateDer::from(issued.cert_der.clone())];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8.clone()));
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(issued.cert_der.clone()))
            .unwrap();
        let client_cfg = caph_tls::config::client_config(roots, &[b"h2"]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host_owned = host.to_owned();
        let client_task = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();
            caph_tls::stream::connect(tcp, client_cfg, ServerName::try_from(host_owned).unwrap())
                .await
                .unwrap()
        });
        let (server_tcp, peer) = listener.accept().await.unwrap();
        server_tcp.set_nodelay(true).unwrap();
        let server_tls = caph_tls::accept_tcp_with_prefix(server_tcp, &[], Arc::new(server_cfg))
            .await
            .unwrap();
        let client_tls = client_task.await.unwrap();
        assert!(
            !server_tls.is_ktls(),
            "default H2 TLS must use buffered rustls"
        );
        let mut raw = server_tls.into_raw_rustls().ok().unwrap().unwrap();
        raw.set_buffer_limit(Some(H2_TLS_CIPHER_SLAB));
        let _ = caph_sys::set_tcp_notsent_lowat(raw.as_raw_fd(), H2_TCP_NOTSENT_LOWAT);
        let _ = raw.take_written_bytes();
        (client_tls, raw, peer)
    }

    #[test]
    fn token_encoding_and_slot_aba_generation_protection() {
        let tok = encode_token(4095, 0xCAFE_BABE);
        assert_eq!(decode_token(tok), (4095, 0xCAFE_BABE));
        assert_ne!(tok, EVENTFD_TOKEN);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (_c1, s1, p1) = tcp_pair().await;
            let (idx1, gen1) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(idx1, 0);
            assert_ne!(gen1, 0);
            reactor.close_slot(0, false);

            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx2, gen2) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(idx2, 0);
            assert_ne!(gen2, 0);
            assert_ne!(
                gen1, gen2,
                "reused slot must carry fresh nonzero generation"
            );

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c2, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Stale gen1 MUST be completely ignored!
            let clock = BatchClock::capture(reactor.epoch);
            let mut budget = 16;
            let mut tx = 0;
            assert!(!reactor.service_slot_guarded(0, gen1, clock, &mut budget, &mut tx));
            assert_eq!(budget, 16);
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            // Real gen2 services request inline on the reactor!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            let mut buf = Vec::new();
            let mut got_body = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            while got_body.len() < 2 {
                assert!(Instant::now() < dl);
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), read_buf(&mut c2, &mut buf))
                        .await;
                for (kind, _flags, sid, payload) in parse_h2_frames(&buf) {
                    if kind == frame::DATA && sid == 1 {
                        got_body = payload;
                    }
                }
            }
            assert_eq!(got_body, b"ok");

            reactor.shutdown_drain();
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn deduped_fifo_ready_queue_and_conditional_epollout_arm_disarm() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut c1, s1, p1) = tcp_pair().await;
            let block_writes = Arc::new(AtomicUsize::new(usize::MAX));
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.block_writes_remaining = Arc::clone(&block_writes);
            let (idx, _slot_gen) = reactor
                .enroll_one(make_enrolled_mock(&shared, t1, p1), Instant::now())
                .unwrap();

            // 1. Deduplicated FIFO: enqueueing the same live slot 5 times
            //    must insert only ONE entry in `reactor.ready_queue`.
            for _ in 0..5 {
                reactor.enqueue_ready(idx, true);
            }
            assert_eq!(reactor.ready_queue.len(), 1);
            assert!(reactor.meta[idx].in_ready_queue);

            // 2. Conditional EPOLLOUT: writes hit WouldBlock during Drive 1 -> arms EPOLLOUT;
            //    unblocking writes on Drive 2 drains completely -> immediately disarms EPOLLOUT!
            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c1, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.meta[idx].epoll_interest,
                EpollInterest::RwRdhup,
                "real WouldBlock on write MUST arm EPOLLOUT"
            );
            assert_eq!(reactor.epoll_out_arms, 1);
            assert_eq!(reactor.epoll_out_disarms, 0);

            block_writes.store(0, Ordering::Release);
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.meta[idx].epoll_interest,
                EpollInterest::InRdhup,
                "draining output MUST disarm EPOLLOUT immediately"
            );
            assert_eq!(reactor.epoll_out_disarms, 1);

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl);
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), read_buf(&mut c1, &mut buf))
                        .await;
                if parse_h2_frames(&buf)
                    .iter()
                    .any(|(k, _, sid, p)| *k == frame::DATA && *sid == 1 && p == b"ok")
                {
                    break;
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn active_poll_window_is_zero_and_tdg_groups_pipelined_responses_into_headers_then_data() {
        assert_eq!(ACTIVE_POLL_WINDOW, Duration::ZERO);
        assert_eq!(H2_SERVICE_BUDGET, 1);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"2".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Send preface + 20 pipelined small GETs in one burst.
            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[]);
            for i in 0..20u32 {
                burst.extend_from_slice(&encode_get_request(&mut enc, 1 + i * 2, b"/b"));
            }
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // ONE drive_once: Phase A runs TDG with worker TerminalRun, detaches
            // scratch, pushes slot to FlushBatch, and Phase B flushes all 20!
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(!more, "idle after Phase B drain must not spin");
            assert_eq!(calls.load(Ordering::SeqCst), 20);
            assert_eq!(
                reactor.phase_b_flushes, 1,
                "small inline reply must flush in Phase B"
            );
            assert!(reactor.flush_batch.is_empty());
            assert!(
                reactor.terminal_scratch.is_some(),
                "worker TerminalRun scratch must always return detached after slot visit"
            );
            assert_eq!(
                reactor.slots[idx]
                    .as_deref()
                    .unwrap()
                    .core
                    .conn
                    .terminal_pending_len(),
                0
            );

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            let frames = loop {
                assert!(
                    Instant::now() < dl,
                    "timed out waiting for 20 grouped responses"
                );
                let _ = tokio::time::timeout(
                    Duration::from_millis(100),
                    read_buf(&mut client, &mut buf),
                )
                .await;
                let parsed = parse_h2_frames(&buf);
                let data_count = parsed
                    .iter()
                    .filter(|(k, flags, _, _)| {
                        *k == frame::DATA && (*flags & frame::END_STREAM) != 0
                    })
                    .count();
                if data_count == 20 {
                    break parsed;
                }
            };

            // Filter response frames (HEADERS & DATA on odd stream IDs 1..=39)
            // and verify strict TDG grouped ordering: ALL 20 HEADERS precede
            // ALL 20 DATA(END_STREAM) in FIFO order (`H1..H20, D1..D20`)!
            let resp_frames: Vec<(u8, u32)> = frames
                .iter()
                .filter(|(k, _, sid, _)| *sid > 0 && (*k == frame::HEADERS || *k == frame::DATA))
                .map(|(k, _, sid, _)| (*k, *sid))
                .collect();
            assert_eq!(resp_frames.len(), 40);
            // Note: stream 1 may cold-encode via send_dynamic_headers_with_date_plan
            // (also TDG-eligible!) and streams 3..39 replay via send_indexed_plan_inline;
            // ALL 20 HEADERS must come before ALL 20 DATA frames!
            for (pos, &(kind, sid)) in resp_frames[..20].iter().enumerate() {
                assert_eq!(
                    kind,
                    frame::HEADERS,
                    "first 20 frames must be HEADERS (pos {pos})"
                );
                assert_eq!(sid, 1 + (pos as u32) * 2);
            }
            for (pos, &(kind, sid)) in resp_frames[20..].iter().enumerate() {
                assert_eq!(kind, frame::DATA, "last 20 frames must be DATA (pos {pos})");
                assert_eq!(sid, 1 + (pos as u32) * 2);
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn rsf_phase_b_unconditionally_drains_flush_batch_on_wall_hit_and_skips_stale_generations() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"rsf".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            // Force wall_hit immediately after the FIRST Phase A slot!
            reactor.max_drive_wall_time = Duration::ZERO;
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut c1, s1, p1) = tcp_pair().await;
            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx1, gen1) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let (_idx2, _gen2) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();

            let mut enc1 = Encoder::new();
            let mut r1 = PREFACE.to_vec();
            frame::settings(&mut r1, &[]);
            r1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/one"));
            write_all(&mut c1, &r1).await.unwrap();

            let mut enc2 = Encoder::new();
            let mut r2 = PREFACE.to_vec();
            frame::settings(&mut r2, &[]);
            r2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/two"));
            write_all(&mut c2, &r2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Inject a stale ticket for idx1 with wrong generation into FlushBatch
            // before driving to verify Phase B skips stale entries cleanly!
            reactor
                .flush_batch
                .entries
                .push((idx1, gen1.wrapping_add(99)));

            // Drive 1: wall_hit stops Phase A after slot 1, leaving slot 2 in ready_queue,
            // yet Phase B STILL drains FlushBatch unconditionally!
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                more,
                "slot 2 deferred by wall_hit must return more_work=true"
            );
            assert!(
                reactor.flush_batch.is_empty(),
                "Phase B MUST drain FlushBatch unconditionally even when wall_hit occurred"
            );
            assert_eq!(reactor.phase_b_flushes, 1);
            assert_eq!(reactor.stale_flush_skips, 1);
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            // Client 1's response MUST ALREADY be on the wire after Drive 1!
            let mut b1 = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(
                    Instant::now() < dl,
                    "slot 1 response stranded in FlushBatch"
                );
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), read_buf(&mut c1, &mut b1))
                        .await;
                if parse_h2_frames(&b1)
                    .iter()
                    .any(|(k, _, sid, p)| *k == frame::DATA && *sid == 1 && p == b"rsf")
                {
                    break;
                }
            }

            // Drive 2 services slot 2 and flushes it in Phase B as well!
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert!(reactor.flush_batch.is_empty());

            let mut b2 = Vec::new();
            let dl2 = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl2, "slot 2 response missing");
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), read_buf(&mut c2, &mut b2))
                        .await;
                if parse_h2_frames(&b2)
                    .iter()
                    .any(|(k, _, sid, p)| *k == frame::DATA && *sid == 1 && p == b"rsf")
                {
                    break;
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn strict_32k_input_compaction_bounded_classes_and_idle_shrink() {
        let calls = Arc::new(AtomicUsize::new(0));
        let shared = make_shared(
            "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
            Arc::clone(&calls),
            b"ok".to_vec(),
        );
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let info = ConnInfo::new(peer, 8443, false, None).with_local_port(8443);
        let mut core = H2ConnCore::new(shared, info, Instant::now());

        // 1. Fresh connection starts at class 0 (`cap == 0`).
        assert_eq!(core.input.capacity(), 0);

        // 2. First read grows strictly to 8 KiB class.
        let m1 = core.prepare_input_for_read(H2_INPUT_DESIRED_SPARE);
        assert_eq!(core.input.capacity(), 8 * 1024);
        assert_eq!(m1, 8 * 1024);

        // 3. Partial bytes at end of 8 KiB grow strictly to 16 KiB class.
        core.input.extend_from_slice(&vec![0xAAu8; 6 * 1024]);
        let m2 = core.prepare_input_for_read(H2_INPUT_DESIRED_SPARE);
        assert_eq!(core.input.capacity(), 16 * 1024);
        assert_eq!(m2, 10 * 1024);

        // 4. Partial bytes beyond 8 KiB grow strictly to 32 KiB (`H2_INPUT_CAP`).
        core.input.extend_from_slice(&vec![0xBBu8; 4 * 1024]);
        let m3 = core.prepare_input_for_read(H2_INPUT_DESIRED_SPARE);
        assert_eq!(core.input.capacity(), H2_INPUT_CAP);
        assert_eq!(m3, H2_INPUT_CAP - 10 * 1024);

        // 5. Simulate repeated cursor advances near the end of the 32 KiB buffer
        //    (the exact old drive.rs:1972-2002 bug where `input_pos < 16 KiB`
        //    failed to compact before `reserve(32 KiB)` blew capacity to 64/128 KiB!).
        core.input.clear();
        core.input_pos = 0;
        let tail_payload: Vec<u8> = (0..18_000usize).map(|i| (i % 251) as u8).collect();
        for round in 0..32u8 {
            core.input.clear();
            core.input_pos = 0;
            // Prefix of 10 KiB (< old 16 KiB threshold) + 18 KiB unconsumed = 28 KiB (spare 4 KiB < 8 KiB).
            core.input.extend_from_slice(&vec![round; 10 * 1024]);
            core.input.extend_from_slice(&tail_payload);
            core.input_pos = 10 * 1024;
            let max_add = core.prepare_input_for_read(H2_INPUT_DESIRED_SPARE);
            assert_eq!(
                core.input.capacity(),
                H2_INPUT_CAP,
                "capacity must NEVER exceed 32 KiB on round {round}"
            );
            assert_eq!(core.input_pos, 0, "must compact prefix BEFORE growing");
            assert_eq!(core.input.len(), tail_payload.len());
            assert_eq!(core.unconsumed_input(), tail_payload.as_slice());
            assert_eq!(max_add, H2_INPUT_CAP - tail_payload.len());
        }

        // 6. Idle trim shrinks empty buffer cleanly back to class 0 (`cap == 0`).
        core.input_pos = core.input.len();
        assert!(core.has_trimmable_caches());
        core.trim_idle_caches();
        assert_eq!(core.input.len(), 0);
        assert_eq!(core.input_pos, 0);
        assert_eq!(core.input.capacity(), 0);
    }

    #[test]
    fn unified_fifo_fairness_rotates_bulk_slots_in_64k_tx_quanta() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'F'; 200 * 1024],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let tx_log = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
            let (mut c1, s1, p1) = tcp_pair().await;
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.tx_log = Some(Arc::clone(&tx_log));
            t1.log_id = 1;
            let (mut c2, s2, p2) = tcp_pair().await;
            let mut t2 = LoopbackMockTransport::new(s2);
            t2.tx_log = Some(Arc::clone(&tx_log));
            t2.log_id = 2;

            reactor
                .enroll_one(make_enrolled_mock(&shared, t1, p1), Instant::now())
                .unwrap();
            reactor
                .enroll_one(make_enrolled_mock(&shared, t2, p2), Instant::now())
                .unwrap();

            let mut enc1 = Encoder::new();
            let mut req1 = PREFACE.to_vec();
            frame::settings(&mut req1, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut req1, 0, 2 << 20);
            req1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/big1"));
            write_all(&mut c1, &req1).await.unwrap();

            let mut enc2 = Encoder::new();
            let mut req2 = PREFACE.to_vec();
            frame::settings(&mut req2, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut req2, 0, 2 << 20);
            req2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/big2"));
            write_all(&mut c2, &req2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drain clients concurrently while driving reactor ticks.
            let r1 = tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut body_len = 0usize;
                let dl = Instant::now() + Duration::from_secs(3);
                while body_len < 200 * 1024 {
                    assert!(Instant::now() < dl);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        read_buf(&mut c1, &mut buf),
                    )
                    .await;
                    body_len = parse_h2_frames(&buf)
                        .iter()
                        .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                        .map(|(_, _, _, p)| p.len())
                        .sum();
                }
                body_len
            });
            let r2 = tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut body_len = 0usize;
                let dl = Instant::now() + Duration::from_secs(3);
                while body_len < 200 * 1024 {
                    assert!(Instant::now() < dl);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        read_buf(&mut c2, &mut buf),
                    )
                    .await;
                    body_len = parse_h2_frames(&buf)
                        .iter()
                        .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                        .map(|(_, _, _, p)| p.len())
                        .sum();
                }
                body_len
            });

            let dl = Instant::now() + Duration::from_secs(3);
            while !r1.is_finished() || !r2.is_finished() {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert_eq!(r1.await.unwrap(), 200 * 1024);
            assert_eq!(r2.await.unwrap(), 200 * 1024);

            // Verify every single write call stayed <= 64 KiB quantum AND the two
            // bulk connections strictly interleaved turns instead of one hogging!
            let log = tx_log.lock().unwrap();
            assert!(!log.is_empty());
            let mut switches = 0usize;
            for w in log.windows(2) {
                if w[0].0 != w[1].0 {
                    switches += 1;
                }
            }
            for &(_, n) in log.iter() {
                assert!(
                    n <= H2_TLS_PLAINTEXT_BATCH,
                    "single TX write {n} exceeded 64 KiB quantum"
                );
            }
            assert!(
                switches >= 2,
                "bulk slots must interleave round robin FIFO turns, got log: {log:?}"
            );

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn backpressured_epollin_pauses_without_escalation_and_resumes_below_watermark() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'P'; 512 * 1024],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Send preface + wide window + 16 requests (8 MiB total) while client
            // does NOT read so the real loopback TCP send buffer fills to genuine
            // kernel `EAGAIN` (testing real Linux epoll `OutOnly` EPOLLIN masking!).
            const INITIAL_REQS: u32 = 16;
            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[(setting::INITIAL_WINDOW_SIZE, 16 << 20)]);
            frame::window_update(&mut burst, 0, 16 << 20);
            for i in 0..INITIAL_REQS {
                burst.extend_from_slice(&encode_get_request(
                    &mut enc,
                    1 + i * 2,
                    format!("/p{i}").as_bytes(),
                ));
            }
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Drive until real kernel TX returns `WouldBlock` and pauses EPOLLIN (`OutOnly`).
            let dl_pause = Instant::now() + Duration::from_secs(3);
            loop {
                let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                if reactor.meta[idx].rx_paused && !more {
                    break;
                }
                assert!(
                    Instant::now() < dl_pause,
                    "expected real kernel TCP backpressure to set rx_paused=true (rx_paused={}, epoll={:?}, more={more}, pending={}, runnable={}, escalations={})",
                    reactor.meta[idx].rx_paused,
                    reactor.meta[idx].epoll_interest,
                    reactor.slots[idx]
                        .as_deref()
                        .map_or(0, |s| s.core.conn.pending_output_len()),
                    reactor.slots[idx]
                        .as_deref()
                        .is_some_and(|s| s.core.conn.has_runnable_output()),
                    reactor.escalations,
                );
            }
            assert_eq!(reactor.live_count(), 1);
            assert_eq!(reactor.escalations, 0, "backpressure MUST NOT escalate");
            assert!(reactor.meta[idx].rx_paused);
            assert_eq!(reactor.meta[idx].epoll_interest, EpollInterest::OutOnly);

            // Client sends an extra request while TX is still kernel-full: because
            // `OutOnly` masks `EPOLLIN` in real Linux epoll, reactor MUST NOT spin
            // and MUST NOT escalate!
            let extra_sid = 1 + INITIAL_REQS * 2;
            let extra = encode_get_request(&mut enc, extra_sid, b"/p-extra");
            write_all(&mut client, &extra).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let more2 = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(!more2, "unread EPOLLIN while rx_paused must NOT spin");
            assert_eq!(reactor.live_count(), 1);
            assert_eq!(reactor.escalations, 0, "EPOLLIN under TX backlog MUST NOT escalate");
            assert!(reactor.meta[idx].rx_paused);
            assert_eq!(reactor.meta[idx].epoll_interest, EpollInterest::OutOnly);

            // Now drain from client: kernel TCP send buffer frees up, real `EPOLLOUT`
            // wakes reactor, TX drains below `INTAKE_RESUME_WATER`, reactor restores
            // `InRdhup`, reads `extra_sid`, and delivers ALL 17 responses with 0 escalations!
            let total_expected = (INITIAL_REQS + 1) as usize;
            let reader = tokio::spawn(async move {
                let mut rx = Vec::new();
                let mut parsed_off = 0usize;
                let mut ended_count = 0usize;
                let mut saw_extra = false;
                let dl = Instant::now() + Duration::from_secs(5);
                loop {
                    assert!(
                        Instant::now() < dl,
                        "timed out waiting for all {total_expected} responses (got {ended_count}, extra={saw_extra})"
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_millis(50),
                        read_buf(&mut client, &mut rx),
                    )
                    .await;
                    while rx.len() - parsed_off >= frame::HEADER_LEN {
                        let hdr = frame::FrameHeader::parse(
                            rx[parsed_off..parsed_off + frame::HEADER_LEN]
                                .try_into()
                                .unwrap(),
                        );
                        let end = parsed_off + frame::HEADER_LEN + hdr.length as usize;
                        if end > rx.len() {
                            break;
                        }
                        if hdr.kind == frame::DATA && hdr.has(frame::END_STREAM) {
                            ended_count += 1;
                            if hdr.stream == extra_sid {
                                saw_extra = true;
                            }
                        }
                        parsed_off = end;
                    }
                    if ended_count == total_expected && saw_extra {
                        return (ended_count, saw_extra);
                    }
                }
            });

            let dl = Instant::now() + Duration::from_secs(5);
            while !reader.is_finished() {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            let (ended_count, saw_extra) = reader.await.unwrap();
            assert_eq!(ended_count, total_expected);
            assert!(saw_extra);
            assert_eq!(reactor.escalations, 0);
            assert!(!reactor.meta[idx].rx_paused);
            assert_eq!(reactor.meta[idx].epoll_interest, EpollInterest::InRdhup);
            assert_eq!(calls.load(Ordering::SeqCst), total_expected);

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn async_static_file_miss_completes_inside_reactor_with_coalescing_gen_and_reset_safety() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-h2-reactor-static-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let payload_a = vec![b'A'; 24 * 1024];
            let payload_b = b"hello-static-reactor-b".to_vec();
            std::fs::write(dir.join("a.bin"), &payload_a).unwrap();
            std::fs::write(dir.join("b.txt"), &payload_b).unwrap();

            let caphfile = format!(
                "{{\n access_log off\n}}\nhttp://localhost:8443 {{\n files {}\n}}\n",
                dir.display()
            );
            let cfg = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let shared = Shared::new(cfg).unwrap();

            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 1. Cold static miss across TWO concurrent connections requesting `/a.bin`:
            //    must coalesce into ONE shared FS pool job, wake via eventfd, and answer
            //    both connections inside H2Reactor with ZERO escalations!
            let (mut c1, s1, p1) = tcp_pair().await;
            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx1, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let (_idx2, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();

            let mut enc1 = Encoder::new();
            let mut r1 = PREFACE.to_vec();
            frame::settings(&mut r1, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut r1, 0, 1 << 20);
            r1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/a.bin"));
            write_all(&mut c1, &r1).await.unwrap();

            let mut enc2 = Encoder::new();
            let mut r2 = PREFACE.to_vec();
            frame::settings(&mut r2, &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)]);
            frame::window_update(&mut r2, 0, 1 << 20);
            r2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/a.bin"));
            write_all(&mut c2, &r2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // First drive submits ONE coalesced FS load for `/a.bin` (0 escalations!).
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.escalations, 0, "cold static miss MUST NOT escalate");
            assert_eq!(reactor.live_count(), 2);
            assert!(
                reactor.fs_jobs_submitted <= 1,
                "concurrent cold misses for same path must coalesce (submitted={})",
                reactor.fs_jobs_submitted
            );

            // Wait for eventfd wakeup + drain both responses completely.
            let mut rx1 = Vec::new();
            let mut rx2 = Vec::new();
            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(
                    Instant::now() < dl,
                    "timed out waiting for async static misses"
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut c1, &mut rx1))
                        .await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut c2, &mut rx2))
                        .await;
                let body1: Vec<u8> = parse_h2_frames(&rx1)
                    .into_iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .flat_map(|(_, _, _, p)| p)
                    .collect();
                let body2: Vec<u8> = parse_h2_frames(&rx2)
                    .into_iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .flat_map(|(_, _, _, p)| p)
                    .collect();
                if body1.len() == payload_a.len() && body2.len() == payload_a.len() {
                    assert_eq!(body1, payload_a);
                    assert_eq!(body2, payload_a);
                    break;
                }
            }
            assert_eq!(reactor.escalations, 0);

            // 2. Generation mismatch & stream reset safety:
            //    Inject a synthetic stale completion for `idx1` with wrong generation
            //    AND a completion for an already reset stream on `idx1`, verify both
            //    are discarded cleanly and `idx1` keeps serving `/b.txt`!
            let wrong_gen = reactor.meta[idx1].generation.wrapping_add(77);
            let stale_key = Arc::new(StaticLoadKey {
                cache_key: files::FileCacheKey {
                    instance: shared.current().instance,
                    generation: shared.current().generation,
                    site: 0,
                    route: 0,
                },
                path: Box::from(&b"/stale.txt"[..]),
                accept_encoding: None,
            });
            reactor.pending_static_loads.insert(
                Arc::clone(&stale_key),
                vec![
                    StaticWaiter {
                        slot_idx: idx1,
                        generation: wrong_gen,
                        stream_id: 99,
                        head_only: false,
                        authority: Box::default(),
                    },
                    StaticWaiter {
                        slot_idx: idx1,
                        generation: reactor.meta[idx1].generation,
                        stream_id: 101, // NOT in slot.pending_fs_streams (simulates reset!)
                        head_only: false,
                        authority: Box::default(),
                    },
                ],
            );
            reactor.inflight_fs_waiters += 2;
            reactor.completions.push(StaticLoadCompletion {
                key: stale_key,
                outcome: H2StaticLoadOutcome::FallbackToSlowPath,
            });
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.escalations, 0,
                "stale generation and reset stream completions must be silently discarded"
            );
            assert_eq!(reactor.inflight_fs_waiters, 0);

            // Send cold `/b.txt` on stream 3 PLUS immediate RST_STREAM(3) + cold `/b.txt` on stream 5.
            let mut burst_reset = encode_get_request(&mut enc1, 3, b"/b.txt");
            frame::rst_stream(&mut burst_reset, 3, caph_http::h2::ErrorCode::Cancel);
            burst_reset.extend_from_slice(&encode_get_request(&mut enc1, 5, b"/b.txt"));
            write_all(&mut c1, &burst_reset).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let dl2 = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(
                    Instant::now() < dl2,
                    "timed out waiting for stream 5 after reset"
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut c1, &mut rx1))
                        .await;
                let body5: Vec<u8> = parse_h2_frames(&rx1)
                    .into_iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 5)
                    .flat_map(|(_, _, _, p)| p)
                    .collect();
                if body5 == payload_b {
                    break;
                }
            }
            assert_eq!(reactor.escalations, 0);
            assert!(
                !parse_h2_frames(&rx1)
                    .iter()
                    .any(|(k, _, sid, _)| *k == frame::DATA && *sid == 3),
                "reset stream 3 must not receive DATA"
            );

            reactor.shutdown_drain();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn raw_rustls_stream_reactor_end_to_end_tdg_partial_writes_eof_and_escalation_conservation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttps://rustls-reactor.test:8443 {\n module /fast fast\n respond /slow \"escalated-rustls-ok\"\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );

            // Part 1: Real TLS 1.3 `RawRustlsStream` + `GatherSlab` inside `H2Reactor`:
            // pipelined TDG grouping + clean `close_notify` EOF + `try_shutdown`!
            let mut reactor = H2ReactorCore::<RawRustlsStream>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, raw, peer) = rustls_h2_pair("rustls-reactor.test").await;
            reactor
                .enroll_one(
                    make_enrolled(
                        &shared,
                        raw,
                        peer,
                        true,
                        Some("rustls-reactor.test".to_owned()),
                    ),
                    Instant::now(),
                )
                .unwrap();

            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[]);
            for i in 0..10u32 {
                burst.extend_from_slice(&encode_get_request_host(
                    &mut enc,
                    1 + i * 2,
                    b"https",
                    b"rustls-reactor.test:8443",
                    b"/fast",
                ));
            }
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(3);
            let frames = loop {
                assert!(Instant::now() < dl, "timed out on RawRustlsStream TDG burst");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(20),
                    read_buf(&mut client, &mut rx),
                )
                .await;
                let parsed = parse_h2_frames(&rx);
                if parsed
                    .iter()
                    .filter(|(k, flags, _, _)| {
                        *k == frame::DATA && (*flags & frame::END_STREAM) != 0
                    })
                    .count()
                    == 10
                {
                    break parsed;
                }
            };
            assert_eq!(calls.load(Ordering::SeqCst), 10);
            assert_eq!(reactor.escalations, 0);
            let resp_kinds: Vec<u8> = frames
                .iter()
                .filter(|(k, _, sid, _)| *sid > 0 && (*k == frame::HEADERS || *k == frame::DATA))
                .map(|(k, _, _, _)| *k)
                .collect();
            assert_eq!(resp_kinds.len(), 20);
            assert!(resp_kinds[..10].iter().all(|&k| k == frame::HEADERS));
            assert!(resp_kinds[10..].iter().all(|&k| k == frame::DATA));

            // Clean TLS `close_notify` EOF drains GOAWAY and shuts down inside reactor!
            caph_http::io::shutdown(&mut client).await.unwrap();
            let dl_eof = Instant::now() + Duration::from_secs(2);
            while reactor.live_count() > 0 {
                assert!(Instant::now() < dl_eof, "CleanEof did not close RawRustlsStream slot");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(10),
                    read_buf(&mut client, &mut rx),
                )
                .await;
            }
            assert_eq!(reactor.escalations, 0);
            drop(client);

            // Part 2: Legitimate escalation (`into_tokio_rustls`) with inline `/fast`
            // output + slow `/slow` + trailing pipelined `/slow` in the SAME TLS burst:
            // verifies `detach_terminal_scratch()` / `seal_terminal()` and ZERO lost
            // or duplicated bytes across `slot.input`, `rustls` plaintext, and `OutputQueue`!
            let (mut client2, raw2, peer2) = rustls_h2_pair("rustls-reactor.test").await;
            reactor
                .enroll_one(
                    make_enrolled(
                        &shared,
                        raw2,
                        peer2,
                        true,
                        Some("rustls-reactor.test".to_owned()),
                    ),
                    Instant::now(),
                )
                .unwrap();

            let mut enc2 = Encoder::new();
            let mut esc_burst = PREFACE.to_vec();
            frame::settings(&mut esc_burst, &[]);
            esc_burst.extend_from_slice(&encode_get_request_host(
                &mut enc2,
                1,
                b"https",
                b"rustls-reactor.test:8443",
                b"/fast",
            ));
            esc_burst.extend_from_slice(&encode_get_request_host(
                &mut enc2,
                3,
                b"https",
                b"rustls-reactor.test:8443",
                b"/slow",
            ));
            esc_burst.extend_from_slice(&encode_get_request_host(
                &mut enc2,
                5,
                b"https",
                b"rustls-reactor.test:8443",
                b"/slow",
            ));
            write_all(&mut client2, &esc_burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(reactor.escalations, 1);
            assert!(
                reactor.terminal_scratch.is_some(),
                "escalation must detach TerminalRun scratch back to worker"
            );

            let mut rx2 = Vec::new();
            let mut cursor = 0usize;
            let mut dec = Decoder::new(4096);
            let mut got1 = Vec::new();
            let mut got3 = Vec::new();
            let mut got5 = Vec::new();
            let dl_esc = Instant::now() + Duration::from_secs(3);
            while got1 != b"ok" || got3 != b"escalated-rustls-ok" || got5 != b"escalated-rustls-ok"
            {
                assert!(Instant::now() < dl_esc, "timed out on escalated RawRustlsStream");
                let _ = tokio::time::timeout(
                    Duration::from_millis(100),
                    read_buf(&mut client2, &mut rx2),
                )
                .await;
                while rx2.len() - cursor >= HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        rx2[cursor..cursor + HEADER_LEN].try_into().unwrap(),
                    );
                    let total = HEADER_LEN + hdr.length as usize;
                    if rx2.len() - cursor < total {
                        break;
                    }
                    let payload = &rx2[cursor + HEADER_LEN..cursor + total];
                    cursor += total;
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut fields = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut fields).unwrap();
                        }
                        frame::DATA => match hdr.stream {
                            1 => got1.extend_from_slice(payload),
                            3 => got3.extend_from_slice(payload),
                            5 => got5.extend_from_slice(payload),
                            _ => {}
                        },
                        _ => {}
                    }
                }
            }
            assert_eq!(got1, b"ok");
            assert_eq!(got3, b"escalated-rustls-ok");
            assert_eq!(got5, b"escalated-rustls-ok");

            drop(client2);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated RawRustlsStream guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn seamless_escalation_to_tokio_preserves_requests_hpack_and_linear_guards() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module /fast fast\n respond /slow \"escalated-ok\"\n}\n",
                Arc::clone(&calls),
                b"fast-ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();
            assert_eq!(reactor.live_count(), 1);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);
            assert_eq!(shared.admission.open(), 1);

            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[]);
            burst.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            burst.extend_from_slice(&encode_get_request(&mut enc, 3, b"/slow"));
            write_all(&mut client, &burst).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(reactor.escalations, 1);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 1);
            assert_eq!(shared.admission.open(), 1);

            let mut buf = Vec::new();
            let mut cursor = 0usize;
            let mut dec = Decoder::new(4096);
            let mut got1 = Vec::new();
            let mut got3 = Vec::new();
            let mut got5 = Vec::new();
            let mut sent5 = false;
            let dl = Instant::now() + Duration::from_secs(3);
            while got1 != b"fast-ok" || got3 != b"escalated-ok" || got5 != b"escalated-ok" {
                assert!(Instant::now() < dl, "timed out waiting for escalated responses");
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    read_buf(&mut client, &mut buf),
                )
                .await;
                while buf.len() - cursor >= HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        buf[cursor..cursor + HEADER_LEN].try_into().unwrap(),
                    );
                    let total = HEADER_LEN + hdr.length as usize;
                    if buf.len() - cursor < total {
                        break;
                    }
                    let payload = &buf[cursor + HEADER_LEN..cursor + total];
                    cursor += total;
                    match hdr.kind {
                        frame::HEADERS => {
                            let mut fields = FieldList::default();
                            dec.decode(payload, 64 * 1024, &mut fields).unwrap();
                        }
                        frame::DATA => match hdr.stream {
                            1 => got1.extend_from_slice(payload),
                            3 => got3.extend_from_slice(payload),
                            5 => got5.extend_from_slice(payload),
                            _ => {}
                        },
                        _ => {}
                    }
                }
                if !sent5 && got3 == b"escalated-ok" {
                    sent5 = true;
                    write_all(&mut client, &encode_get_request(&mut enc, 5, b"/slow"))
                        .await
                        .unwrap();
                }
            }
            assert_eq!(got1, b"fast-ok");
            assert_eq!(got3, b"escalated-ok");
            assert_eq!(got5, b"escalated-ok");

            drop(client);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn near_rekey_limit_triggers_graceful_goaway_and_idle_timeout_drains_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n timeouts {\n idle 120ms\n }\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut c1, s1, p1) = tcp_pair().await;
            let near_rekey = Arc::new(AtomicBool::new(false));
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.near_rekey = Arc::clone(&near_rekey);
            let (idx1, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, t1, p1), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_get_request(&mut enc, 1, b"/fast"));
            write_all(&mut c1, &init).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;

            near_rekey.store(true, Ordering::Release);
            reactor.enqueue_ready(idx1, false);
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl, "expected graceful GOAWAY on near_rekey_limit");
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    read_buf(&mut c1, &mut buf),
                )
                .await;
                if parse_h2_frames(&buf).iter().any(|(k, _, _, _)| *k == frame::GOAWAY) {
                    break;
                }
            }

            let (_c2, s2, p2) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            reactor.close_slot(idx1, false);
            assert_eq!(reactor.live_count(), 1);
            tokio::time::sleep(Duration::from_millis(180)).await;
            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0, "idle slot must close cleanly");
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_flushes_burst_beyond_turn_frame_budget_and_partial_trailing_frame_without_stall() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'X'; 512],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            let mut enc = Encoder::new();
            let mut burst = PREFACE.to_vec();
            frame::settings(&mut burst, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut burst, 0, 2 << 20);
            for i in 0..150u32 {
                let sid = 1 + i * 2;
                burst.extend_from_slice(&encode_get_request(&mut enc, sid, b"/burst"));
            }
            burst.extend_from_slice(&[0x00, 0x00, 0x10, frame::HEADERS]);
            write_all(&mut client, &burst).await.unwrap();

            let mut received = Vec::new();
            let dl = Instant::now() + Duration::from_secs(3);
            let mut completed_streams = 0usize;
            while completed_streams < 150 {
                assert!(
                    Instant::now() < dl,
                    "timed out after {completed_streams}/150 responses"
                );
                drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(10),
                    read_buf(&mut client, &mut received),
                )
                .await;
                completed_streams = parse_h2_frames(&received)
                    .iter()
                    .filter(|(k, flags, _, _)| {
                        *k == frame::DATA && (*flags & frame::END_STREAM) != 0
                    })
                    .count();
            }
            assert_eq!(completed_streams, 150);
            assert_eq!(calls.load(Ordering::SeqCst), 150);

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn expired_epoll_backoff_recovers_cleanly_without_livelock() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            reactor.epoll_err_streak = MAX_CONSECUTIVE_EPOLL_ERRS;
            reactor.epoll_retry_at_ms = Some(0);

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/recover"));
            write_all(&mut client, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                reactor.epoll_retry_at_ms.is_none(),
                "expired epoll_retry_at_ms must clear cleanly"
            );
            assert_eq!(reactor.epoll_err_streak, 0);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(!more, "recovered idle reactor must not spin more_work=true");

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn reactor_reads_ping_during_sustained_runnable_output_and_escalates_on_blocked_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'M'; 2 * 1024 * 1024],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 8 << 20)]);
            frame::window_update(&mut req, 0, 8 << 20);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/huge"));
            write_all(&mut client, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            let mut ctrl = Vec::new();
            let opaque = [9, 8, 7, 6, 5, 4, 3, 2];
            frame::ping(&mut ctrl, opaque, false);
            frame::rst_stream(&mut ctrl, 1, caph_http::h2::ErrorCode::Cancel);
            write_all(&mut client, &ctrl).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                !reactor.slots[idx]
                    .as_deref()
                    .unwrap()
                    .core
                    .conn
                    .has_runnable_output(),
                "RST_STREAM must be read during sustained runnable output"
            );
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl, "expected PING ACK while draining");
                let _ =
                    tokio::time::timeout(Duration::from_millis(50), read_buf(&mut client, &mut rx))
                        .await;
                if parse_h2_frames(&rx).iter().any(|(k, f, _, p)| {
                    *k == frame::PING && (*f & frame::ACK) != 0 && p.as_slice() == opaque
                }) {
                    break;
                }
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            }
            reactor.shutdown_drain();

            // Blocked `try_shutdown()` (WouldBlock) with unread peer bytes escalates cleanly.
            let calls2 = Arc::new(AtomicUsize::new(0));
            let shared2 = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls2),
                b"ok".to_vec(),
            );
            let mut reactor2 = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let (mut c2, s2, p2) = tcp_pair().await;
            let mut t2 = LoopbackMockTransport::new(s2);
            t2.block_shutdown_remaining = Arc::new(AtomicUsize::new(1));
            reactor2
                .enroll_one(make_enrolled_mock(&shared2, t2, p2), Instant::now())
                .unwrap();

            write_all(&mut c2, b"NOT_AN_HTTP2_PREFACE_EXTRA_UNREAD_BYTES")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor2.live_count(),
                0,
                "blocked try_shutdown() must escalate slot out of level triggered reactor"
            );
            assert_eq!(reactor2.escalations, 1);

            drop(c2);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared2.connections.load(Ordering::Relaxed) > 0 || shared2.admission.open() > 0 {
                assert!(
                    Instant::now() < dl_close,
                    "escalated shutdown guards leaked"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn sub_ms_deadline_ceil_rounding_and_sweep_deadlines_defer_propagation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(128).unwrap();

            let exact = reactor.epoch + Duration::from_millis(50);
            let sub_ms = reactor.epoch + Duration::from_millis(50) + Duration::from_micros(1);
            let near_end = reactor.epoch + Duration::from_millis(50) + Duration::from_micros(999);
            assert_eq!(reactor.instant_to_ms_ceil(exact), 50);
            assert_eq!(reactor.instant_to_ms_ceil(sub_ms), 51);
            assert_eq!(reactor.instant_to_ms_ceil(near_end), 51);

            let mut clients = Vec::new();
            let past = reactor.epoch;
            for _ in 0..(MAX_SLOTS_PER_DRIVE + 4) {
                let (c, s, p) = tcp_pair().await;
                clients.push(c);
                let (idx, _) = reactor
                    .enroll_one(
                        make_enrolled_mock(&shared, LoopbackMockTransport::new(s), p),
                        Instant::now(),
                    )
                    .unwrap();
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.grace_deadline = Some(past);
                reactor.update_slot_deadline(idx);
            }
            assert_eq!(reactor.live_count(), MAX_SLOTS_PER_DRIVE + 4);

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                more,
                "overflowing sweep_deadlines beyond MAX_SLOTS_PER_DRIVE must enqueue remaining slots and return more_work=true"
            );
            assert!(
                !reactor.ready_queue.is_empty(),
                "excess due slots must be enqueued into deduplicated ready_queue"
            );

            let dl = Instant::now() + Duration::from_secs(2);
            while reactor.live_count() > 0 {
                assert!(Instant::now() < dl, "deferred sweep slots stranded");
                drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(clients);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn post_flush_near_rekey_limit_emits_graceful_goaway_on_same_turn() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'R'; 2048],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, server, peer) = tcp_pair().await;
            let mut transport = LoopbackMockTransport::new(server);
            transport.flip_rekey_after_written = Some(512);
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_get_request(&mut enc, 1, b"/rekey"));
            write_all(&mut client, &init).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(
                reactor.slots[idx]
                    .as_deref()
                    .unwrap()
                    .grace_deadline
                    .is_some(),
                "post flush near_rekey_limit must arm grace_deadline on the same turn"
            );

            let mut buf = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(
                    Instant::now() < dl,
                    "graceful GOAWAY must already be written to the socket on the same turn"
                );
                let _ = tokio::time::timeout(
                    Duration::from_millis(100),
                    read_buf(&mut client, &mut buf),
                )
                .await;
                if parse_h2_frames(&buf)
                    .iter()
                    .any(|(k, _, _, _)| *k == frame::GOAWAY)
                {
                    break;
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn sweep_deadlines_respects_budget_for_expired_abort_closes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (_c1, s1, p1) = tcp_pair().await;
            let (_c2, s2, p2) = tcp_pair().await;
            let now = Instant::now();
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    now,
                )
                .unwrap();
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    now,
                )
                .unwrap();

            for idx in 0..reactor.slots.len() {
                if let Some(slot) = reactor.slots[idx].as_deref_mut() {
                    slot.core.mark_aborted_slow(false);
                    slot.abort_deadline = Some(reactor.epoch);
                    reactor.update_slot_deadline(idx);
                }
            }

            let clock = BatchClock::capture(reactor.epoch);
            let mut budget = 1usize;
            let mut wall_hit = false;
            let mut tick_tx = 0usize;
            reactor.sweep_deadlines(
                clock,
                Instant::now(),
                &mut budget,
                &mut wall_hit,
                &mut tick_tx,
            );
            assert_eq!(budget, 0);
            assert_eq!(
                reactor.live_count(),
                1,
                "only 1 expired abort close allowed within budget=1"
            );
            assert_eq!(
                reactor.ready_queue.len(),
                1,
                "excess expired abort slot must be enqueued in ready_queue"
            );

            drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.live_count(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn rsf_flush_batch_caps_at_64_slots_and_deduplicates_early_flush() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"hi".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(128).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            const SLOTS: usize = H2_MAX_FLUSH_SLOTS + 6;
            let mut clients = Vec::with_capacity(SLOTS);
            for _ in 0..SLOTS {
                let (mut c, s, p) = tcp_pair().await;
                reactor
                    .enroll_one(
                        make_enrolled_mock(&shared, LoopbackMockTransport::new(s), p),
                        Instant::now(),
                    )
                    .unwrap();
                let mut enc = Encoder::new();
                let mut req = PREFACE.to_vec();
                frame::settings(&mut req, &[]);
                req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/rsf64"));
                write_all(&mut c, &req).await.unwrap();
                clients.push(c);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Verify duplicate push into FlushBatch never exceeds 1 entry per slot.
            let clock = BatchClock::capture(reactor.epoch);
            let mut tick_tx = 0usize;
            let gen0 = reactor.meta[0].generation;
            reactor.push_flush_batch(0, gen0, clock, &mut tick_tx);
            reactor.push_flush_batch(0, gen0, clock, &mut tick_tx);
            assert_eq!(reactor.flush_batch.len(), 1);
            reactor.drain_flush_batch(clock, &mut tick_tx);
            assert!(reactor.flush_batch.is_empty());

            // Drive until all 70 slots complete (early FlushBatch drain fires at 64).
            let dl = Instant::now() + Duration::from_secs(3);
            while calls.load(Ordering::SeqCst) < SLOTS {
                assert!(Instant::now() < dl, "not all 70 slots serviced");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert!(
                reactor.phase_b_flushes >= SLOTS,
                "all {SLOTS} small responses must flush via RSF FlushBatch (got {})",
                reactor.phase_b_flushes
            );
            assert!(reactor.flush_batch.is_empty());

            for mut c in clients {
                let mut rx = Vec::new();
                let dl_r = Instant::now() + Duration::from_secs(2);
                loop {
                    assert!(Instant::now() < dl_r, "missing response on client");
                    let _ =
                        tokio::time::timeout(Duration::from_millis(50), read_buf(&mut c, &mut rx))
                            .await;
                    if parse_h2_frames(&rx).iter().any(|(k, flags, sid, p)| {
                        *k == frame::DATA
                            && *sid == 1
                            && (*flags & frame::END_STREAM) != 0
                            && p == b"hi"
                    }) {
                        break;
                    }
                }
            }

            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn raw_rustls_stream_large_response_multi_record_plaintext_and_buffered_escalation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let big_body = vec![b'Z'; 256 * 1024];
            let shared = make_shared(
                "{\n access_log off\n}\nhttps://rustls-big.test:8443 {\n module /big fast\n respond /slow \"slow-after-big\"\n}\n",
                Arc::clone(&calls),
                big_body.clone(),
            );
            let mut reactor = H2ReactorCore::<RawRustlsStream>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            let (mut client, raw, peer) = rustls_h2_pair("rustls-big.test").await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled(
                        &shared,
                        raw,
                        peer,
                        true,
                        Some("rustls-big.test".to_owned()),
                    ),
                    Instant::now(),
                )
                .unwrap();

            // Send preface + wide window + 1 large 256 KiB request (`> 64 KiB` quantum and `> 68 KiB` GatherSlab).
            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut req, 0, 2 << 20);
            req.extend_from_slice(&encode_get_request_host(
                &mut enc,
                1,
                b"https",
                b"rustls-big.test:8443",
                b"/big",
            ));
            write_all(&mut client, &req).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Read 256 KiB response cleanly across multiple 64 KiB RawRustlsStream + GatherSlab flushes.
            let mut rx = Vec::new();
            let mut data_len = 0usize;
            let mut parsed_off = 0usize;
            let mut done = false;
            let dl = Instant::now() + Duration::from_secs(4);
            while !done {
                assert!(Instant::now() < dl, "timed out draining 256 KiB RawRustlsStream response");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(20),
                    read_buf(&mut client, &mut rx),
                )
                .await;
                while rx.len() - parsed_off >= frame::HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        rx[parsed_off..parsed_off + frame::HEADER_LEN]
                            .try_into()
                            .unwrap(),
                    );
                    let end = parsed_off + frame::HEADER_LEN + hdr.length as usize;
                    if end > rx.len() {
                        break;
                    }
                    if hdr.kind == frame::DATA && hdr.stream == 1 {
                        assert!(
                            rx[parsed_off + frame::HEADER_LEN..end]
                                .iter()
                                .all(|&b| b == b'Z')
                        );
                        data_len += hdr.length as usize;
                        if hdr.has(frame::END_STREAM) {
                            done = true;
                        }
                    }
                    parsed_off = end;
                }
            }
            assert_eq!(data_len, big_body.len());
            assert_eq!(reactor.escalations, 0);

            // Now send multiple separate TLS records: one `/big` (fills `OutputQueue`),
            // followed by `/slow` (triggers escalation while `OutputQueue` AND trailing
            // `rustls` plaintext records are BOTH non-empty!).
            let r_big = encode_get_request_host(
                &mut enc,
                3,
                b"https",
                b"rustls-big.test:8443",
                b"/big",
            );
            let r_slow1 = encode_get_request_host(
                &mut enc,
                5,
                b"https",
                b"rustls-big.test:8443",
                b"/slow",
            );
            let r_slow2 = encode_get_request_host(
                &mut enc,
                7,
                b"https",
                b"rustls-big.test:8443",
                b"/slow",
            );
            write_all(&mut client, &r_big).await.unwrap();
            write_all(&mut client, &r_slow1).await.unwrap();
            write_all(&mut client, &r_slow2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Ensure `idx` escalates cleanly without losing a single byte across stream 3, 5, 7!
            let dl_esc = Instant::now() + Duration::from_secs(3);
            while reactor.live_count() > 0 {
                assert!(Instant::now() < dl_esc, "expected escalation on /slow");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert_eq!(reactor.escalations, 1);
            assert!(!reactor.meta[idx].is_occupied());

            let mut s3_len = 0usize;
            let mut s5_body = Vec::new();
            let mut s7_body = Vec::new();
            let mut s3_done = false;
            let mut s5_done = false;
            let mut s7_done = false;
            let dl_all = Instant::now() + Duration::from_secs(4);
            while !(s3_done && s5_done && s7_done) {
                assert!(
                    Instant::now() < dl_all,
                    "escalated streams incomplete: s3={s3_len}/{s3_done} s5={s5_done} s7={s7_done}"
                );
                let _ = tokio::time::timeout(
                    Duration::from_millis(50),
                    read_buf(&mut client, &mut rx),
                )
                .await;
                while rx.len() - parsed_off >= frame::HEADER_LEN {
                    let hdr = frame::FrameHeader::parse(
                        rx[parsed_off..parsed_off + frame::HEADER_LEN]
                            .try_into()
                            .unwrap(),
                    );
                    let end = parsed_off + frame::HEADER_LEN + hdr.length as usize;
                    if end > rx.len() {
                        break;
                    }
                    let payload = &rx[parsed_off + frame::HEADER_LEN..end];
                    if hdr.kind == frame::DATA {
                        match hdr.stream {
                            3 => {
                                assert!(payload.iter().all(|&b| b == b'Z'));
                                s3_len += payload.len();
                                if hdr.has(frame::END_STREAM) {
                                    s3_done = true;
                                }
                            }
                            5 => {
                                s5_body.extend_from_slice(payload);
                                if hdr.has(frame::END_STREAM) {
                                    s5_done = true;
                                }
                            }
                            7 => {
                                s7_body.extend_from_slice(payload);
                                if hdr.has(frame::END_STREAM) {
                                    s7_done = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    parsed_off = end;
                }
            }
            assert_eq!(s3_len, big_body.len());
            assert_eq!(s5_body, b"slow-after-big");
            assert_eq!(s7_body, b"slow-after-big");

            drop(client);
            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated rustls guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn async_static_miss_404_fallback_and_escalation_preserves_pending_fs_streams() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-h2-reactor-static-fb-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("present.txt"), b"present-static-ok").unwrap();

            let caphfile = format!(
                "{{\n access_log off\n}}\nhttp://localhost:8443 {{\n respond /slow \"slow-sibling-ok\"\n files {}\n}}\n",
                dir.display()
            );
            let cfg = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let shared = Shared::new(cfg).unwrap();

            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // Part 1: Cold miss on `/missing.txt` hits FS pool -> FallbackToSlowPath ->
            // clean escalation -> 404 response!
            let (mut c1, s1, p1) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();

            let mut enc1 = Encoder::new();
            let mut r1 = PREFACE.to_vec();
            frame::settings(&mut r1, &[]);
            r1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/missing.txt"));
            write_all(&mut c1, &r1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let mut rx1 = Vec::new();
            let dl1 = Instant::now() + Duration::from_secs(3);
            let mut dec1 = caph_http::hpack::Decoder::new(4096);
            let mut got_404 = false;
            while !got_404 {
                assert!(Instant::now() < dl1, "timed out waiting for escalated 404");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(Duration::from_millis(20), read_buf(&mut c1, &mut rx1))
                    .await;
                for (k, _, sid, payload) in parse_h2_frames(&rx1) {
                    if k == frame::HEADERS && sid == 1 {
                        let mut fields = caph_http::hpack::FieldList::default();
                        dec1.decode(&payload, 64 * 1024, &mut fields).unwrap();
                        if fields.iter().next() == Some((&b":status"[..], &b"404"[..])) {
                            got_404 = true;
                        }
                    }
                }
            }
            assert_eq!(reactor.escalations, 1);
            drop(c1);

            // Part 2: Cold static miss `/present.txt` on stream 1 PLUS slow `/slow`
            // on stream 3 in the SAME burst -> escalation transfers BOTH `PendingFsStream`
            // (stream 1) and triggering slow event (stream 3) via `initial_events`!
            let (mut c2, s2, p2) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();
            let mut enc2 = Encoder::new();
            let mut r2 = PREFACE.to_vec();
            frame::settings(&mut r2, &[]);
            r2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/present.txt"));
            r2.extend_from_slice(&encode_get_request(&mut enc2, 3, b"/slow"));
            write_all(&mut c2, &r2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let mut rx2 = Vec::new();
            let dl2 = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(Instant::now() < dl2, "pending FS stream or slow sibling hung after escalation");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(Duration::from_millis(20), read_buf(&mut c2, &mut rx2))
                    .await;
                let frames = parse_h2_frames(&rx2);
                let b1: Vec<u8> = frames
                    .iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .flat_map(|(_, _, _, p)| p.iter().copied())
                    .collect();
                let b3: Vec<u8> = frames
                    .iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 3)
                    .flat_map(|(_, _, _, p)| p.iter().copied())
                    .collect();
                if b1 == b"present-static-ok" && b3 == b"slow-sibling-ok" {
                    break;
                }
            }
            assert_eq!(reactor.escalations, 2);
            drop(c2);

            let dl_close = Instant::now() + Duration::from_secs(2);
            while shared.connections.load(Ordering::Relaxed) > 0 || shared.admission.open() > 0 {
                assert!(Instant::now() < dl_close, "escalated static guards leaked");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn compute_post_slot_keep_updates_rx_paused_and_distinguishes_local_tls_control() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'Q'; 200 * 1024],
            );
            let (_c, s, peer) = tcp_pair().await;
            let enrolled = make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer);
            let now = Instant::now();
            let mut slot = H2ConnSlot {
                stream: enrolled.stream,
                core: H2ConnCore::new(enrolled.shared, enrolled.info, now),
                admitted: enrolled.admitted,
                conn_guard: enrolled.conn_guard,
                grace_deadline: None,
                eof_deadline: None,
                abort_deadline: None,
                write_deadline: None,
                pending_fs_streams: Vec::new(),
                tx_credit: TxCreditState::Flowing,
            };

            // 1. Stalled socket + pending output reaching H2_REACTOR_INTAKE_CAP
            //    must compute `rx_paused = true` (`OutOnly`) and `requeue = false`.
            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 1024 * 1024)]);
            frame::window_update(&mut req, 0, 1024 * 1024);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/big"));
            slot.core.input.extend_from_slice(&req);
            let _ = slot.core.process_input_with_grace(now, false);
            slot.core.conn.flush_batched();
            slot.core.buffered_input_ready = true;
            assert!(slot.core.conn.pending_output_len() >= H2_REACTOR_INTAKE_CAP);

            match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(&slot, false, true)
            {
                PostSlotAction::Keep {
                    need_epoll_out,
                    rx_paused,
                    requeue,
                } => {
                    assert!(need_epoll_out);
                    assert!(
                        rx_paused,
                        "stalled TX at or above H2_REACTOR_INTAKE_CAP must pause RX"
                    );
                    assert!(!requeue, "stalled paused slot must wait for EPOLLOUT");
                }
                _ => panic!("expected Keep action"),
            }

            // 2. Non stalled socket (`socket_stalled == false`) with pending output
            //    keeps `need_epoll_out = false`, `rx_paused = false`, and `requeue = true`.
            match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(
                &slot, false, false,
            ) {
                PostSlotAction::Keep {
                    need_epoll_out,
                    rx_paused,
                    requeue,
                } => {
                    assert!(!need_epoll_out);
                    assert!(!rx_paused);
                    assert!(requeue);
                }
                _ => panic!("expected Keep action"),
            }
        });
    }

    #[test]
    fn cold_static_fanout_coalesces_beyond_1024_waiters_with_zero_escalations_and_budgeted_drain() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-h2-reactor-cold-fanout-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let body = b"cold-coalesced-payload-ok";
            std::fs::write(dir.join("hot.txt"), body).unwrap();

            let caphfile = format!(
                "{{\n access_log off\n}}\nhttp://localhost:8443 {{\n files {}\n}}\n",
                dir.display()
            );
            let cfg = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
            let shared = Shared::new(cfg).unwrap();

            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // 40 connections * 32 concurrent streams = 1,280 cold waiters (> old 1,024 cap!)
            // all requesting the same cold URI simultaneously.
            const CONNS: usize = 40;
            const STREAMS_PER_CONN: u32 = 32;
            assert!(CONNS * (STREAMS_PER_CONN as usize) > 1024);
            assert!(CONNS * (STREAMS_PER_CONN as usize) <= MAX_INFLIGHT_FS_WAITERS);

            let mut clients = Vec::with_capacity(CONNS);
            for _ in 0..CONNS {
                let (mut c, s, peer) = tcp_pair().await;
                reactor
                    .enroll_one(
                        make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer),
                        Instant::now(),
                    )
                    .unwrap();
                let mut enc = Encoder::new();
                let mut burst = PREFACE.to_vec();
                frame::settings(&mut burst, &[]);
                for k in 0..STREAMS_PER_CONN {
                    let sid = 1 + 2 * k;
                    burst.extend_from_slice(&encode_get_request(&mut enc, sid, b"/hot.txt"));
                }
                write_all(&mut c, &burst).await.unwrap();
                clients.push((c, Vec::new()));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;

            let dl = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(
                    Instant::now() < dl,
                    "timed out draining 1,280 cold static streams"
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let mut all_done = true;
                for (c, rx) in &mut clients {
                    let _ = tokio::time::timeout(Duration::from_millis(1), read_buf(c, rx)).await;
                    let completed = parse_h2_frames(rx)
                        .into_iter()
                        .filter(|(k, f, _, p)| {
                            *k == frame::DATA && (f & frame::END_STREAM) != 0 && p == body
                        })
                        .count();
                    if completed < STREAMS_PER_CONN as usize {
                        all_done = false;
                    }
                }
                if all_done {
                    break;
                }
                tokio::task::yield_now().await;
            }

            assert_eq!(
                reactor.escalations, 0,
                "1,280 cold coalesced waiters must trigger ZERO escalations"
            );
            assert!(
                reactor.fs_jobs_submitted <= 2,
                "1,280 requests for one URI must coalesce into ~1 FS job, got {}",
                reactor.fs_jobs_submitted
            );
            assert_eq!(reactor.inflight_fs_waiters, 0);
            assert!(reactor.pending_fs_completions.is_empty());

            drop(clients);
            reactor.shutdown_drain();
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn flush_batch_drains_at_intermediate_threshold_and_preserves_unconditional_phase_b() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(64).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            const CONNS: usize = H2_FLUSH_DRAIN_THRESHOLD + 4;
            let mut clients = Vec::with_capacity(CONNS);
            for _ in 0..CONNS {
                let (mut c, s, peer) = tcp_pair().await;
                reactor
                    .enroll_one(
                        make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer),
                        Instant::now(),
                    )
                    .unwrap();
                let mut enc = Encoder::new();
                let mut burst = PREFACE.to_vec();
                frame::settings(&mut burst, &[]);
                burst.extend_from_slice(&encode_get_request(&mut enc, 1, b"/ok"));
                write_all(&mut c, &burst).await.unwrap();
                clients.push((c, Vec::new()));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;

            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(
                    Instant::now() < dl,
                    "timed out waiting for FlushBatch responses"
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                assert!(
                    reactor.flush_batch.is_empty(),
                    "Phase B must always leave FlushBatch empty after every drive"
                );
                let mut all_done = true;
                for (c, rx) in &mut clients {
                    let _ = tokio::time::timeout(Duration::from_millis(2), read_buf(c, rx)).await;
                    let ok = parse_h2_frames(rx).into_iter().any(|(k, f, sid, p)| {
                        k == frame::DATA && sid == 1 && (f & frame::END_STREAM) != 0 && p == b"ok"
                    });
                    if !ok {
                        all_done = false;
                    }
                }
                if all_done {
                    break;
                }
            }
            assert!(reactor.phase_b_flushes >= CONNS);
            assert_eq!(reactor.escalations, 0);
            assert!(
                reactor.flush_batch.entries.capacity() >= H2_MAX_FLUSH_SLOTS,
                "FlushBatch entries must preserve preallocated capacity across drains"
            );
            assert!(
                reactor.flush_batch.drain_buf.capacity() >= H2_MAX_FLUSH_SLOTS,
                "FlushBatch drain_buf must preserve preallocated capacity across drains"
            );

            drop(clients);
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn async_fd_spurious_eventfd_wakeup_never_loses_subsequent_socket_readiness() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"awake".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            let (_idx, _gen) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Perform handshake first so the connection is quiet and idle.
            let mut enc = Encoder::new();
            let mut preface = PREFACE.to_vec();
            frame::settings(&mut preface, &[]);
            write_all(&mut client, &preface).await.unwrap();

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl, "timed out on handshake");
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(5), read_buf(&mut client, &mut rx))
                        .await;
                if parse_h2_frames(&rx)
                    .iter()
                    .any(|(k, f, _, _)| *k == frame::SETTINGS && (*f & frame::ACK) != 0)
                {
                    break;
                }
            }
            rx.clear();

            // Inject a spurious `eventfd` wakeup with an EMPTY completion queue
            // so `harvest_epoll_events` returns `false` inside step 5's
            // `AsyncFd::poll_read_ready` loop. The reactor MUST drain epoll to
            // `Ok(0)` -> `guard.clear_ready()` -> re-poll `poll_read_ready(cx)`
            // so Tokio's `ScheduledIo` keeps the task waker registered!
            reactor.completions.eventfd.signal().unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;

            // Spawn a delayed client request while a real Tokio future awaits
            // `poll_drive` wakeups ONLY via `cx.waker()` (no polling timer!).
            let client_task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let req = encode_get_request(&mut enc, 1, b"/wake");
                write_all(&mut client, &req).await.unwrap();
                let mut buf = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    assert!(
                        Instant::now() < deadline,
                        "client timed out: lost AsyncFd wakeup"
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_millis(200),
                        read_buf(&mut client, &mut buf),
                    )
                    .await;
                    if parse_h2_frames(&buf).into_iter().any(|(k, f, sid, p)| {
                        k == frame::DATA
                            && sid == 1
                            && (f & frame::END_STREAM) != 0
                            && p == b"awake"
                    }) {
                        return;
                    }
                }
            });

            // Drive reactor purely via real Tokio waker notifications until the
            // client receives its response (a lost wakeup would hang and fail
            // the 1s timeout!).
            let reactor_fut = async {
                let mut done_polls = 0usize;
                let mut idle_parks = 0usize;
                std::future::poll_fn(|cx| {
                    let more = reactor.poll_drive(cx, timer.as_mut(), &mut armed, true);
                    done_polls += 1;
                    if calls.load(Ordering::Acquire) >= 1 && !more {
                        return Poll::Ready((done_polls, idle_parks));
                    }
                    if more {
                        cx.waker().wake_by_ref();
                    } else {
                        idle_parks += 1;
                    }
                    Poll::Pending
                })
                .await
            };
            let (_, idle_parks) = tokio::time::timeout(Duration::from_secs(2), reactor_fut)
                .await
                .expect("reactor MUST wake on socket readiness after spurious eventfd");
            assert!(
                idle_parks >= 1,
                "reactor must have parked cleanly on AsyncFd"
            );
            tokio::time::timeout(Duration::from_secs(2), client_task)
                .await
                .expect("client received response")
                .unwrap();
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn inflight_fs_waiters_does_not_leak_when_live_count_reaches_zero() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;

            // Simulate 200 completed coalesced waiters (> 128 per-drive cap)
            // sitting in `pending_fs_completions` after all slots closed
            // (`live_count == 0`).
            let key = Arc::new(StaticLoadKey {
                cache_key: files::FileCacheKey {
                    instance: shared.current().instance,
                    generation: shared.current().generation,
                    site: 0,
                    route: 0,
                },
                path: Box::from(&b"/burst.txt"[..]),
                accept_encoding: None,
            });
            let mut waiters = VecDeque::with_capacity(200);
            for i in 0..200u32 {
                waiters.push_back(StaticWaiter {
                    slot_idx: 0,
                    generation: 999,
                    stream_id: 1 + i * 2,
                    head_only: false,
                    authority: Box::default(),
                });
            }
            reactor.pending_fs_completions.push_back(PendingFsCompletion {
                key,
                outcome: H2StaticLoadOutcome::FallbackToSlowPath,
                waiters,
                front_invalidated: false,
            });
            reactor.inflight_fs_waiters = 200;
            assert_eq!(reactor.live_count, 0);

            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(!more);
            assert!(reactor.pending_fs_completions.is_empty());
            assert_eq!(
                reactor.inflight_fs_waiters, 0,
                "discarding pending_fs_completions at live_count == 0 must subtract all remaining waiters"
            );
        });
    }

    #[test]
    fn escalation_after_clean_eof_cancels_incomplete_request_and_preserves_eof_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n respond 200 \"done\"\n}\n",
                Arc::clone(&calls),
                Vec::new(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Send preface + SETTINGS + incomplete POST HEADERS (`END_STREAM = false`),
            // then immediately send TCP FIN (`CleanEof`) in the same burst so the
            // reactor decodes the non-fast request and observes CleanEof in one
            // bounded RX pass before escalating.
            let mut enc = Encoder::new();
            let mut block = Vec::new();
            enc.encode(
                [
                    (b":method".as_slice(), b"POST".as_slice()),
                    (b":scheme".as_slice(), b"https".as_slice()),
                    (b":authority".as_slice(), b"localhost:8443".as_slice()),
                    (b":path".as_slice(), b"/upload".as_slice()),
                ]
                .into_iter(),
                &mut block,
            );
            let mut wire = PREFACE.to_vec();
            frame::settings(&mut wire, &[]);
            frame::headers(&mut wire, 1, &block, false, 16_384);
            write_all(&mut client, &wire).await.unwrap();
            caph_http::io::shutdown(&mut client).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.escalations, 1, "incomplete POST must escalate");
            assert_eq!(reactor.live_count, 0);

            // Escalated Tokio Driver must cancel the incomplete stream with
            // RST_STREAM(CANCEL) and close cleanly instead of hanging forever.
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(Instant::now() < dl, "timed out waiting for escalated EOF cancel");
                match tokio::time::timeout(Duration::from_millis(100), read_buf(&mut client, &mut rx)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
            let frames = parse_h2_frames(&rx);
            assert!(
                frames.iter().any(|(k, _, sid, _)| *k == frame::RST_STREAM && *sid == 1),
                "escalated incomplete request after CleanEof must emit RST_STREAM(CANCEL), got: {frames:?}"
            );
            assert!(
                frames.iter().any(|(k, _, _, _)| *k == frame::GOAWAY),
                "escalated CleanEof must emit GOAWAY"
            );
        });
    }

    #[test]
    fn graceful_shutdown_closing_still_reads_window_update_to_drain_admitted_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let big_body = vec![b'Z'; 128 * 1024];
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                big_body.clone(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(server), peer),
                    Instant::now(),
                )
                .unwrap();

            // Send GET /big WITHOUT widening flow-control windows (default 65,535 B).
            let mut enc = Encoder::new();
            let mut wire = PREFACE.to_vec();
            frame::settings(&mut wire, &[]);
            wire.extend_from_slice(&encode_get_request(&mut enc, 1, b"/big"));
            write_all(&mut client, &wire).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let mut rx = Vec::new();
            let mut got_bytes = 0usize;
            let dl = Instant::now() + Duration::from_secs(2);
            while got_bytes < 65_535 {
                assert!(
                    Instant::now() < dl,
                    "timed out draining initial 65535 B window"
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut client, &mut rx))
                        .await;
                got_bytes = parse_h2_frames(&rx)
                    .iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .map(|(_, _, _, p)| p.len())
                    .sum();
            }
            assert_eq!(got_bytes, 65_535);
            assert!(reactor.meta[idx].is_occupied());

            // Simulate graceful shutdown grace deadline expiring: sets
            // `slot.core.closing = true` and invokes `shutdown_now()` (final GOAWAY)
            // while stream 1 is still active and blocked on peer flow control!
            {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.core.closing = true;
                slot.grace_deadline = None;
                slot.core.conn.shutdown_now();
            }
            reactor.enqueue_ready(idx, false);
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;

            // Now client sends WINDOW_UPDATE on stream 0 and stream 1 WHILE
            // `slot.core.closing == true`. Reactor MUST still read these control
            // frames and drain the remaining 65,537 bytes cleanly!
            let mut wu = Vec::new();
            frame::window_update(&mut wu, 0, 256 * 1024);
            frame::window_update(&mut wu, 1, 256 * 1024);
            write_all(&mut client, &wu).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            let dl2 = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(
                    Instant::now() < dl2,
                    "closing slot failed to consume WINDOW_UPDATE (got {got_bytes}/{} bytes)",
                    big_body.len()
                );
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut client, &mut rx))
                        .await;
                let frames = parse_h2_frames(&rx);
                got_bytes = frames
                    .iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .map(|(_, _, _, p)| p.len())
                    .sum();
                let saw_end_stream = frames.iter().any(|(k, f, sid, _)| {
                    *k == frame::DATA && *sid == 1 && (*f & frame::END_STREAM) != 0
                });
                if saw_end_stream && reactor.live_count == 0 {
                    break;
                }
            }
            assert_eq!(got_bytes, big_body.len());
            assert_eq!(reactor.escalations, 0);
        });
    }

    #[test]
    fn backpressure_threshold_aligned_to_128kib_with_64kib_resume_hysteresis() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            // 150 KiB body sits strictly inside `[128 KiB, 192 KiB)`!
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'B'; 150 * 1024],
            );
            let (_c, s, peer) = tcp_pair().await;
            let enrolled = make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer);
            let now = Instant::now();
            let mut slot = H2ConnSlot {
                stream: enrolled.stream,
                core: H2ConnCore::new(enrolled.shared, enrolled.info, now),
                admitted: enrolled.admitted,
                conn_guard: enrolled.conn_guard,
                grace_deadline: None,
                eof_deadline: None,
                abort_deadline: None,
                write_deadline: None,
                pending_fs_streams: Vec::new(),
                tx_credit: TxCreditState::Flowing,
            };

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[]);
            frame::window_update(&mut req, 0, 1024 * 1024);
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 1024 * 1024)]);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/mid"));
            slot.core.input.extend_from_slice(&req);
            let _ = slot.core.process_input_with_grace(now, false);
            slot.core.conn.flush_batched();
            slot.core.buffered_input_ready = false;

            let pending = slot.core.conn.pending_output_len();
            assert!(
                (H2_REACTOR_INTAKE_CAP..caph_http::h2::server::INTAKE_PAUSE_WATER)
                    .contains(&pending),
                "expected pending output in [128 KiB, 192 KiB), got {pending}"
            );

            // 1. Stalled socket in `[128 KiB, 192 KiB)` MUST immediately pause RX
            //    (`OutOnly`) so level triggered EPOLLIN cannot spin with no progress.
            match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(&slot, false, true)
            {
                PostSlotAction::Keep {
                    need_epoll_out,
                    rx_paused,
                    requeue,
                } => {
                    assert!(need_epoll_out);
                    assert!(rx_paused, "pending >= 128 KiB must pause RX on write stall");
                    assert!(!requeue);
                }
                _ => panic!("expected Keep"),
            }

            // 2. Drain output to ~90 KiB (> 64 KiB resume watermark): hysteresis
            //    keeps `rx_paused == true`.
            slot.core.conn.advance_output(pending - 90 * 1024);
            match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(&slot, true, true)
            {
                PostSlotAction::Keep { rx_paused, .. } => {
                    assert!(
                        rx_paused,
                        "90 KiB > 64 KiB resume water must keep RX paused"
                    );
                }
                _ => panic!("expected Keep"),
            }

            // 3. Drain output to `<= 64 KiB` (`H2_REACTOR_INTAKE_RESUME`):
            //    must resume RX (`rx_paused == false`) AND requeue locally!
            let cur = slot.core.conn.pending_output_len();
            slot.core
                .conn
                .advance_output(cur - H2_REACTOR_INTAKE_RESUME);
            match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(&slot, true, true)
            {
                PostSlotAction::Keep {
                    rx_paused, requeue, ..
                } => {
                    assert!(!rx_paused, "pending <= 64 KiB must resume RX");
                    assert!(
                        requeue,
                        "transitioning out of rx_paused must requeue locally"
                    );
                }
                _ => panic!("expected Keep"),
            }
        });
    }

    #[test]
    fn shared_per_drive_128_waiter_budget_enforced_across_entry_and_eventfd_harvest() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (_c, s, peer) = tcp_pair().await;
            let (idx, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer),
                    Instant::now(),
                )
                .unwrap();

            // Put 80 stale waiters already in `pending_fs_completions` and 120
            // stale waiters waiting in `completions` + `eventfd` (200 total).
            let key1 = Arc::new(StaticLoadKey {
                cache_key: files::FileCacheKey {
                    instance: shared.current().instance,
                    generation: shared.current().generation,
                    site: 0,
                    route: 0,
                },
                path: Box::from(&b"/part1.txt"[..]),
                accept_encoding: None,
            });
            let key2 = Arc::new(StaticLoadKey {
                cache_key: key1.cache_key,
                path: Box::from(&b"/part2.txt"[..]),
                accept_encoding: None,
            });
            let make_waiters = |n: usize, start_sid: u32| -> Vec<StaticWaiter> {
                (0..n)
                    .map(|i| StaticWaiter {
                        slot_idx: idx,
                        generation: reactor.meta[idx].generation.wrapping_add(1),
                        stream_id: start_sid + (i as u32) * 2,
                        head_only: false,
                        authority: Box::default(),
                    })
                    .collect()
            };
            reactor.pending_fs_completions.push_back(PendingFsCompletion {
                key: key1,
                outcome: H2StaticLoadOutcome::FallbackToSlowPath,
                waiters: VecDeque::from(make_waiters(80, 1)),
                front_invalidated: false,
            });
            reactor
                .pending_static_loads
                .insert(Arc::clone(&key2), make_waiters(120, 201));
            reactor.inflight_fs_waiters = 200;
            reactor.completions.push(StaticLoadCompletion {
                key: key2,
                outcome: H2StaticLoadOutcome::FallbackToSlowPath,
            });

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let more = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(more, "remaining 72 waiters must request continuation drive");
            assert_eq!(
                reactor.inflight_fs_waiters,
                200 - MAX_FS_COMPLETION_WAITERS_PER_DRIVE,
                "single poll_drive must apply strictly at most 128 waiters across entry + eventfd harvest"
            );

            // Second drive finishes the remaining 72 waiters cleanly.
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(reactor.inflight_fs_waiters, 0);
            assert!(reactor.pending_fs_completions.is_empty());
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn locally_observed_peer_closed_schedules_and_dispatches_clean_eof_without_tcp_fin() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            let transport = LoopbackMockTransport::new(server);
            let peer_closed_flag = Arc::clone(&transport.local_peer_closed);
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            // Complete handshake while keeping client TCP socket OPEN (no TCP FIN).
            let mut preface = PREFACE.to_vec();
            frame::settings(&mut preface, &[]);
            write_all(&mut client, &preface).await.unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            loop {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut client, &mut rx))
                        .await;
                if parse_h2_frames(&rx)
                    .iter()
                    .any(|(k, f, _, _)| *k == frame::SETTINGS && (*f & frame::ACK) != 0)
                {
                    break;
                }
            }
            rx.clear();

            // Flip `peer_closed` locally (simulating already consumed TLS
            // `close_notify` with zero buffered plaintext and NO TCP FIN!).
            peer_closed_flag.store(true, Ordering::Release);
            {
                let slot = reactor.slots[idx].as_deref().unwrap();
                assert!(slot.has_pending_local_eof());
                match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(
                    slot, false, false,
                ) {
                    PostSlotAction::Keep { requeue, .. } => {
                        assert!(
                            requeue,
                            "locally observable peer_closed must mark slot for immediate requeue"
                        );
                    }
                    _ => panic!("expected Keep"),
                }
            }

            // Enqueue locally (no socket EPOLLIN / no TCP FIN) and drive:
            // reactor must dispatch CleanEof, emit GOAWAY, and close cleanly!
            reactor.enqueue_ready(idx, false);
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                reactor.live_count, 0,
                "locally observable peer_closed must close idle H2 slot without waiting for TCP FIN"
            );
            let _ =
                tokio::time::timeout(Duration::from_millis(200), read_buf(&mut client, &mut rx))
                    .await;
            assert!(
                parse_h2_frames(&rx)
                    .iter()
                    .any(|(k, _, _, _)| *k == frame::GOAWAY),
                "CleanEof must emit GOAWAY before closing"
            );
        });
    }

    #[test]
    fn dead_static_waiters_pruned_immediately_on_reset_close_and_escalation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (_c1, s1, p1) = tcp_pair().await;
            let (_c2, s2, p2) = tcp_pair().await;
            let (idx1, gen1) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let (idx2, gen2) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();

            let load_key = Arc::new(StaticLoadKey {
                cache_key: files::FileCacheKey {
                    instance: shared.current().instance,
                    generation: shared.current().generation,
                    site: 0,
                    route: 0,
                },
                path: Box::from(&b"/slow-disk.bin"[..]),
                accept_encoding: None,
            });
            let dummy_req = || {
                let mut head = caph_http::h1::head::RequestHead::new();
                head.parse(
                    b"GET /slow-disk.bin HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    &caph_http::h1::head::Limits::default(),
                )
                .unwrap();
                Box::new(caph_http::fields::Request {
                    head,
                    content_length: None,
                    websocket: false,
                })
            };

            let waiters = vec![
                StaticWaiter {
                    slot_idx: idx1,
                    generation: gen1,
                    stream_id: 1,
                    head_only: false,
                    authority: Box::default(),
                },
                StaticWaiter {
                    slot_idx: idx1,
                    generation: gen1,
                    stream_id: 3,
                    head_only: false,
                    authority: Box::default(),
                },
                StaticWaiter {
                    slot_idx: idx2,
                    generation: gen2,
                    stream_id: 1,
                    head_only: false,
                    authority: Box::default(),
                },
                StaticWaiter {
                    slot_idx: idx2,
                    generation: gen2,
                    stream_id: 3,
                    head_only: false,
                    authority: Box::default(),
                },
            ];
            reactor
                .pending_static_loads
                .insert(Arc::clone(&load_key), waiters);
            reactor.inflight_fs_waiters = 4;
            for &(idx, sid) in &[(idx1, 1u32), (idx1, 3), (idx2, 1), (idx2, 3)] {
                reactor.slots[idx]
                    .as_deref_mut()
                    .unwrap()
                    .pending_fs_streams
                    .push(PendingFsStream {
                        stream_id: sid,
                        request: dummy_req(),
                        load_key: Arc::clone(&load_key),
                    });
            }

            // 1. Single stream reset prunes exact waiter immediately.
            let removed_key = {
                let slot = reactor.slots[idx1].as_deref_mut().unwrap();
                let pos = slot
                    .pending_fs_streams
                    .iter()
                    .position(|p| p.stream_id == 1)
                    .unwrap();
                slot.pending_fs_streams.remove(pos).load_key
            };
            reactor.prune_single_static_waiter(idx1, gen1, 1, &removed_key);
            assert_eq!(reactor.inflight_fs_waiters, 3);
            assert_eq!(reactor.pending_static_loads[&load_key].len(), 3);

            // 2. Closing slot `idx1` prunes its remaining waiter (stream 3) immediately.
            reactor.close_slot(idx1, false);
            assert_eq!(reactor.inflight_fs_waiters, 2);
            assert_eq!(reactor.pending_static_loads[&load_key].len(), 2);

            // 3. Escalating slot `idx2` prunes BOTH of its waiters immediately.
            reactor.escalate_slot(idx2, None, None, Instant::now());
            assert_eq!(reactor.inflight_fs_waiters, 0);
            assert!(reactor.pending_static_loads[&load_key].is_empty());

            // Late FS completion for the now-empty key discards cleanly with zero underflow.
            reactor.completions.push(StaticLoadCompletion {
                key: Arc::clone(&load_key),
                outcome: H2StaticLoadOutcome::FallbackToSlowPath,
            });
            let mut budget = MAX_FS_COMPLETION_WAITERS_PER_DRIVE;
            let applied = reactor.drain_fs_completions(Instant::now(), &mut budget);
            assert_eq!(applied, 0);
            assert_eq!(reactor.inflight_fs_waiters, 0);
            assert!(reactor.pending_static_loads.is_empty());
        });
    }

    #[test]
    fn flush_batch_drains_immediately_on_sixteenth_insertion_without_realloc() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(32).unwrap();
            let mut clients = Vec::new();
            let mut enrolled_slots = Vec::new();
            for _ in 0..H2_FLUSH_DRAIN_THRESHOLD {
                let (c, s, peer) = tcp_pair().await;
                let (idx, generation) = reactor
                    .enroll_one(
                        make_enrolled_mock(&shared, LoopbackMockTransport::new(s), peer),
                        Instant::now(),
                    )
                    .unwrap();
                enrolled_slots.push((idx, generation));
                clients.push(c);
            }

            let clock = BatchClock::capture(reactor.epoch);
            let mut tx_bytes = 0usize;
            for &(idx, generation) in &enrolled_slots[..H2_FLUSH_DRAIN_THRESHOLD - 1] {
                reactor.push_flush_batch(idx, generation, clock, &mut tx_bytes);
            }
            assert_eq!(
                reactor.flush_batch.len(),
                H2_FLUSH_DRAIN_THRESHOLD - 1,
                "first 15 insertions stay buffered in FlushBatch"
            );

            // Inserting the 16th entry MUST trigger immediate early drain!
            let (idx16, gen16) = enrolled_slots[H2_FLUSH_DRAIN_THRESHOLD - 1];
            reactor.push_flush_batch(idx16, gen16, clock, &mut tx_bytes);
            assert!(
                reactor.flush_batch.is_empty(),
                "inserting the 16th ticket must immediately trigger early drain"
            );
            assert!(reactor.flush_batch.entries.capacity() >= H2_MAX_FLUSH_SLOTS);
            assert!(reactor.flush_batch.drain_buf.capacity() >= H2_MAX_FLUSH_SLOTS);

            drop(clients);
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn idle_closure_clears_grace_deadline_and_closing_ignores_expired_grace_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            let transport = LoopbackMockTransport::new(server);
            let block_writes = Arc::clone(&transport.block_writes_remaining);
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            // Establish an active HTTP/2 connection so `last_fast_activity` is populated.
            let mut enc = Encoder::new();
            let mut init = PREFACE.to_vec();
            frame::settings(&mut init, &[]);
            init.extend_from_slice(&encode_get_request(&mut enc, 1, b"/idle-grace"));
            write_all(&mut client, &init).await.unwrap();
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let mut rx = Vec::new();
            let dl = Instant::now() + Duration::from_secs(2);
            while calls.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut client, &mut rx))
                        .await;
            }
            assert!(reactor.meta[idx].is_occupied());

            // Block writes so final GOAWAY stays resident after idle closure,
            // arm a soon expiring `grace_deadline`, and expire the idle timeout first.
            block_writes.store(16, Ordering::Release);
            let now = Instant::now();
            let old_grace = now + Duration::from_millis(20);
            {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.core.idle = Duration::from_millis(100);
                slot.core.last_fast_activity = Some(now - Duration::from_millis(200));
                slot.grace_deadline = Some(old_grace);
            }
            reactor.update_slot_deadline(idx);

            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert!(reactor.meta[idx].is_occupied());
            {
                let slot = reactor.slots[idx].as_deref().unwrap();
                assert!(slot.core.closing, "idle timeout must enter final closure");
                assert!(
                    slot.grace_deadline.is_none(),
                    "idle closure must clear any outstanding grace_deadline"
                );
                assert_eq!(slot.next_deadline(), slot.write_deadline);
                if let Some(next_dl) = slot.next_deadline() {
                    assert!(
                        next_dl > old_grace,
                        "remaining deadline after idle closure must not be the cleared grace_deadline"
                    );
                }
            }
            drop(client);
            reactor.shutdown_drain();

            // Verify defense in depth on a quiet resident closing slot (no
            // kernel EPOLLOUT readiness): even if an expired `grace_deadline`
            // is present while `core.closing` is true, `next_deadline()`
            // excludes it and `poll_drive` does NOT repeatedly retrigger.
            let calls2 = Arc::new(AtomicUsize::new(0));
            let shared2 = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls2),
                vec![b'G'; 128 * 1024],
            );
            let mut reactor2 = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client2, server2, peer2) = tcp_pair().await;
            let (idx2, _) = reactor2
                .enroll_one(
                    make_enrolled_mock(&shared2, LoopbackMockTransport::new(server2), peer2),
                    Instant::now(),
                )
                .unwrap();

            let mut enc2 = Encoder::new();
            let mut init2 = PREFACE.to_vec();
            frame::settings(&mut init2, &[]);
            init2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/blocked-win"));
            write_all(&mut client2, &init2).await.unwrap();
            let mut rx2 = Vec::new();
            let mut got2 = 0usize;
            let dl2 = Instant::now() + Duration::from_secs(2);
            while got2 < 65_535 {
                assert!(Instant::now() < dl2);
                let _ = drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
                let _ =
                    tokio::time::timeout(Duration::from_millis(10), read_buf(&mut client2, &mut rx2))
                        .await;
                got2 = parse_h2_frames(&rx2)
                    .iter()
                    .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                    .map(|(_, _, _, p)| p.len())
                    .sum();
            }
            assert!(reactor2.meta[idx2].is_occupied());
            assert_eq!(reactor2.meta[idx2].epoll_interest, EpollInterest::InRdhup);

            let stale_past = reactor2.epoch;
            {
                let slot = reactor2.slots[idx2].as_deref_mut().unwrap();
                slot.core.closing = true;
                slot.grace_deadline = Some(stale_past);
                slot.write_deadline = None;
                slot.abort_deadline = None;
                slot.core.conn.shutdown_now();
                let pending = slot.core.conn.pending_output_len();
                slot.core.conn.advance_output(pending);
                assert!(
                    slot.next_deadline().is_none(),
                    "closing slot must exclude grace_deadline from next_deadline()"
                );
            }
            reactor2.update_slot_deadline(idx2);
            assert_eq!(reactor2.meta[idx2].next_deadline_ms, u64::MAX);
            // Force a deadline sweep pass to confirm sweep_deadlines clears
            // earliest_deadline_ms and does not arm an expired wakeup timer.
            reactor2.earliest_deadline_ms = 0;
            armed = None;

            let more1 = drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
            assert!(
                !more1,
                "expired grace_deadline on a closing slot must not trigger reactor wakeups"
            );
            assert_eq!(reactor2.earliest_deadline_ms, u64::MAX);
            assert!(armed.is_none());

            let more2 = drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
            assert!(
                !more2,
                "subsequent poll_drive must stay idle with zero repeated wakeups"
            );
            assert!(armed.is_none());

            drop(client2);
            reactor2.shutdown_drain();
        });
    }

    #[test]
    fn buffered_input_and_local_peer_closed_progress_with_stalled_tx_below_resume_watermark() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Complete buffered frames below H2_REACTOR_INTAKE_RESUME (64 KiB)
            //    must NOT pause RX or stall when TX is stalled.
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'M'; 24 * 1024],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (client, server, peer) = tcp_pair().await;
            let transport = LoopbackMockTransport::new(server);
            let block_writes = Arc::clone(&transport.block_writes_remaining);
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut req1 = PREFACE.to_vec();
            frame::settings(&mut req1, &[(setting::INITIAL_WINDOW_SIZE, 1024 * 1024)]);
            frame::window_update(&mut req1, 0, 1024 * 1024);
            req1.extend_from_slice(&encode_get_request(&mut enc, 1, b"/first"));
            let req2 = encode_get_request(&mut enc, 3, b"/second-buffered");

            let now = Instant::now();
            {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.core.input.extend_from_slice(&req1);
                let _ = slot.core.process_input_with_grace(now, false);
                slot.core.conn.flush_batched();
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                let pending = slot.core.conn.pending_output_len();
                assert!(
                    pending > 0 && pending <= H2_REACTOR_INTAKE_RESUME,
                    "expected pending output in (0, 64 KiB], got {pending}"
                );
                // Stage a complete buffered frame with `buffered_input_ready = true`
                // while TX is stalled and connection was previously unpaused.
                slot.core.input.extend_from_slice(&req2);
                slot.core.buffered_input_ready = true;

                match H2ReactorCore::<LoopbackMockTransport>::compute_post_slot_keep(
                    slot, false, true,
                ) {
                    PostSlotAction::Keep {
                        need_epoll_out,
                        rx_paused,
                        requeue,
                    } => {
                        assert!(need_epoll_out);
                        assert!(
                            !rx_paused,
                            "buffered_input_ready below resume watermark must NOT enter RX pause"
                        );
                        assert!(
                            requeue,
                            "runnable buffered input below resume watermark must requeue locally"
                        );
                    }
                    _ => panic!("expected Keep"),
                }
            }

            // Stall TX writes and enqueue locally (no socket EPOLLIN): reactor
            // must process the buffered stream 3 immediately without waiting
            // for socket writability, keeping EpollInterest::RwRdhup.
            block_writes.store(16, Ordering::Release);
            reactor.enqueue_ready(idx, false);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
            assert_eq!(
                calls.load(Ordering::SeqCst),
                2,
                "buffered GET /second-buffered must execute immediately despite stalled TX <= 64 KiB"
            );
            assert!(reactor.meta[idx].is_occupied());
            assert!(!reactor.meta[idx].rx_paused);
            assert_eq!(reactor.meta[idx].epoll_interest, EpollInterest::RwRdhup);
            drop(client);
            reactor.shutdown_drain();

            // 2. Locally observable TLS EOF (`peer_closed`) with stalled TX,
            //    pending output <= 64 KiB, and `buffered_input_ready == true`
            //    must progress immediately and escalate without waiting for EPOLLOUT.
            let calls2 = Arc::new(AtomicUsize::new(0));
            let shared2 = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls2),
                vec![b'E'; 24 * 1024],
            );
            let mut reactor2 = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (client2, server2, peer2) = tcp_pair().await;
            let transport2 = LoopbackMockTransport::new(server2);
            let block_writes2 = Arc::clone(&transport2.block_writes_remaining);
            let peer_closed2 = Arc::clone(&transport2.local_peer_closed);
            let captured_deadlines2 = Arc::new(Mutex::new(None));
            let mut transport2 = transport2;
            transport2.captured_deadlines = Some(Arc::clone(&captured_deadlines2));
            let (idx2, _) = reactor2
                .enroll_one(
                    make_enrolled_mock(&shared2, transport2, peer2),
                    Instant::now(),
                )
                .unwrap();

            let mut enc2 = Encoder::new();
            let mut init2 = PREFACE.to_vec();
            frame::settings(&mut init2, &[(setting::INITIAL_WINDOW_SIZE, 1024 * 1024)]);
            frame::window_update(&mut init2, 0, 1024 * 1024);
            init2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/before-eof"));
            let trailing_ping = {
                let mut b = Vec::new();
                frame::ping(&mut b, [1, 2, 3, 4, 5, 6, 7, 8], false);
                b
            };
            {
                let slot = reactor2.slots[idx2].as_deref_mut().unwrap();
                slot.core.input.extend_from_slice(&init2);
                let _ = slot.core.process_input_with_grace(Instant::now(), false);
                slot.core.conn.flush_batched();
                assert!(slot.core.conn.pending_output_len() <= H2_REACTOR_INTAKE_RESUME);
                slot.core.input.extend_from_slice(&trailing_ping);
                slot.core.buffered_input_ready = true;
            }
            peer_closed2.store(true, Ordering::Release);
            block_writes2.store(16, Ordering::Release);
            reactor2.enqueue_ready(idx2, false);

            let dl = Instant::now() + Duration::from_secs(2);
            while reactor2.escalations == 0 {
                assert!(
                    Instant::now() < dl,
                    "locally observable peer_closed with stalled TX <= 64 KiB must progress without waiting for EPOLLOUT"
                );
                let _ = drive_once(&mut reactor2, &mut timer, &mut armed, true).await;
            }
            assert_eq!(reactor2.live_count, 0);
            assert!(
                captured_deadlines2
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|d| d.eof_deadline)
                    .is_some(),
                "escalated CleanEof slot must preserve eof_deadline"
            );
            drop(client2);
            reactor2.shutdown_drain();
        });
    }

    #[test]
    fn blocked_try_shutdown_preserves_captured_eof_deadline_consistently() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (client, server, peer) = tcp_pair().await;
            let mut transport = LoopbackMockTransport::new(server);
            let captured_deadlines = Arc::new(Mutex::new(None));
            transport.captured_deadlines = Some(Arc::clone(&captured_deadlines));
            transport
                .block_shutdown_remaining
                .store(1, Ordering::Release);
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            let captured_eof = Instant::now() + Duration::from_millis(250);
            let clock = BatchClock::capture(reactor.epoch);
            let mut tick_tx_bytes = 0usize;
            let action = {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.core.eof = true;
                slot.core.closing = true;
                slot.eof_deadline = Some(captured_eof);
                slot.core.conn.shutdown_now();
                // Drain GOAWAY output so `conn.is_finished() && !has_buffered_output()`
                // enters `try_shutdown()` with `WouldBlock`.
                let pending = slot.core.conn.pending_output_len();
                slot.core.conn.advance_output(pending);
                assert!(slot.core.conn.is_finished());
                assert!(!slot.core.conn.has_buffered_output());

                H2ReactorCore::<LoopbackMockTransport>::flush_slot_and_finalize(
                    slot,
                    &mut reactor.gather_slab,
                    false,
                    0,
                    clock,
                    &mut tick_tx_bytes,
                )
            };

            match action {
                PostSlotAction::Escalate {
                    eof_deadline,
                    initial_event,
                } => {
                    assert!(initial_event.is_none());
                    assert_eq!(
                        eof_deadline,
                        Some(captured_eof),
                        "blocked try_shutdown() must preserve existing slot.eof_deadline"
                    );
                }
                _ => panic!("expected Escalate on blocked try_shutdown"),
            }

            // Also verify `escalate_slot()` prefers stored `slot.eof_deadline`
            // over a later caller supplied fallback deadline.
            let later_deadline = captured_eof + Duration::from_secs(5);
            reactor.escalate_slot(idx, Some(later_deadline), None, clock.now);
            let escalated = captured_deadlines
                .lock()
                .unwrap()
                .expect("escalate_to_tokio must receive deadlines");
            assert_eq!(
                escalated.eof_deadline,
                Some(captured_eof),
                "escalate_slot must prefer stored slot.eof_deadline over a fresh fallback"
            );
            assert!(
                escalated.grace_deadline.is_none(),
                "closing slot must not escalate a grace_deadline"
            );
            drop(client);
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn adaptive_tx_credit_state_machine_and_reactor_backpressure_recovery() {
        // 1. Exhaustive unit check of pure TxCreditState transitions.
        let mut credit = TxCreditState::Flowing;
        assert_eq!(credit.plaintext_quantum(false), H2_TLS_PLAINTEXT_BATCH);
        assert_eq!(credit.plaintext_quantum(true), 0);

        // Clean flush in Flowing stays Flowing (`baseline-h2` fast path).
        assert_eq!(credit.enter_stage_phase(), H2_TLS_PLAINTEXT_BATCH);
        credit.on_flush_result(128, false, false);
        assert_eq!(credit, TxCreditState::Flowing);

        // WouldBlock or residual wants_write transitions Flowing -> Blocked.
        credit.on_flush_result(H2_TLS_PLAINTEXT_BATCH, true, true);
        assert_eq!(credit, TxCreditState::Blocked);
        assert_eq!(credit.plaintext_quantum(true), 0);
        assert_eq!(credit.plaintext_quantum(false), 0);

        // Partial drain while Blocked stays Blocked (0 new plaintext staged).
        credit.on_drain_existing(true, false);
        assert_eq!(credit, TxCreditState::Blocked);
        credit.on_drain_existing(true, true);
        assert_eq!(credit, TxCreditState::Blocked);

        // Clean drain of residual ciphertext transitions Blocked -> Recovering
        // with full fair 64 KiB quantum (`txCredit 2 false = 65536`, zero 16 KiB penalty)
        // while still staging 0 whenever wants_write() is true.
        credit.on_drain_existing(false, false);
        assert_eq!(credit, TxCreditState::Recovering);
        assert_eq!(credit.plaintext_quantum(true), 0);
        assert_eq!(credit.plaintext_quantum(false), H2_TLS_PLAINTEXT_BATCH);
        assert_eq!(credit.enter_stage_phase(), H2_TLS_PLAINTEXT_BATCH);

        // Stall during Recovering flush returns Recovering -> Blocked.
        credit.on_flush_result(H2_TLS_PLAINTEXT_BATCH, true, true);
        assert_eq!(credit, TxCreditState::Blocked);

        // Direct enter_stage_phase from Blocked (e.g. kTLS without control bytes)
        // transitions Blocked -> Recovering and yields fair 64 KiB quantum.
        assert_eq!(credit.enter_stage_phase(), H2_TLS_PLAINTEXT_BATCH);
        assert_eq!(credit, TxCreditState::Recovering);
        credit.on_flush_result(H2_TLS_PLAINTEXT_BATCH, false, false);
        assert_eq!(credit, TxCreditState::Flowing);
        assert_eq!(credit.plaintext_quantum(false), H2_TLS_PLAINTEXT_BATCH);

        // Clean drain with 0 remaining buffered plaintext (staged_plaintext == 0)
        // also returns Recovering -> Flowing instead of lingering in Recovering.
        credit.on_flush_result(H2_TLS_PLAINTEXT_BATCH, true, true);
        assert_eq!(credit, TxCreditState::Blocked);
        credit.on_drain_existing(false, false);
        assert_eq!(credit, TxCreditState::Recovering);
        credit.on_flush_result(0, false, false);
        assert_eq!(credit, TxCreditState::Flowing);

        // 2. End to end H2ReactorCore check: Blocked drains existing wants_write FIRST
        //    with 0 new plaintext staged, resumes fair 64 KiB quantum in Recovering
        //    once residual ciphertext clears (matching Flowing peers with zero 4x
        //    tail penalty), arms EPOLLOUT on stall with zero missed wakeups, and
        //    returns immediately to Flowing on clean flush.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                vec![b'T'; 180 * 1024],
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut client, server, peer) = tcp_pair().await;
            let tx_log = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
            let mut transport = LoopbackMockTransport::new(server);
            let block_writes = Arc::clone(&transport.block_writes_remaining);
            transport.tx_log = Some(Arc::clone(&tx_log));
            transport.log_id = 1;
            let (idx, _) = reactor
                .enroll_one(make_enrolled_mock(&shared, transport, peer), Instant::now())
                .unwrap();

            let mut enc = Encoder::new();
            let mut req = PREFACE.to_vec();
            frame::settings(&mut req, &[(setting::INITIAL_WINDOW_SIZE, 2 << 20)]);
            frame::window_update(&mut req, 0, 2 << 20);
            req.extend_from_slice(&encode_get_request(&mut enc, 1, b"/credit"));

            let now = Instant::now();
            {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                slot.core.input.extend_from_slice(&req);
                let _ = slot.core.process_input_with_grace(now, false);
                slot.core.conn.flush_batched();
                assert_eq!(slot.tx_credit, TxCreditState::Flowing);
                // Simulate residual TLS ciphertext (`pending_control == true`) blocked on WouldBlock.
                slot.stream.pending_control = true;
                block_writes.store(1, Ordering::Release);
            }

            let clock = BatchClock::capture(reactor.epoch);
            let mut tick_tx = 0usize;
            let pending_before = reactor.slots[idx]
                .as_deref()
                .unwrap()
                .core
                .conn
                .pending_output_len();

            // Visit 1: pending_control hits WouldBlock -> 0 plaintext staged, Blocked, EPOLLOUT armed!
            let action1 = {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                H2ReactorCore::<LoopbackMockTransport>::flush_slot_and_finalize(
                    slot,
                    &mut reactor.gather_slab,
                    false,
                    0,
                    clock,
                    &mut tick_tx,
                )
            };
            assert!(matches!(
                action1,
                PostSlotAction::Keep {
                    need_epoll_out: true,
                    ..
                }
            ));
            {
                let slot = reactor.slots[idx].as_deref().unwrap();
                assert_eq!(slot.tx_credit, TxCreditState::Blocked);
                assert_eq!(
                    slot.core.conn.pending_output_len(),
                    pending_before,
                    "Blocked visit with wants_write() == true MUST stage 0 new plaintext"
                );
            }

            // Visit 2: pending_control drains cleanly -> transitions Blocked -> Recovering
            // and stages full fair 64 KiB quantum (`H2_TLS_PLAINTEXT_BATCH`), returning to Flowing!
            tx_log.lock().unwrap().clear();
            let action2 = {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                H2ReactorCore::<LoopbackMockTransport>::flush_slot_and_finalize(
                    slot,
                    &mut reactor.gather_slab,
                    false,
                    0,
                    clock,
                    &mut tick_tx,
                )
            };
            let sent_recovered: usize = tx_log.lock().unwrap().iter().map(|&(_, n)| n).sum();
            assert_eq!(
                sent_recovered, H2_TLS_PLAINTEXT_BATCH,
                "Recovering slot with drained ciphertext MUST receive full fair 64 KiB quantum"
            );
            assert_eq!(
                reactor.slots[idx].as_deref().unwrap().tx_credit,
                TxCreditState::Flowing,
                "clean Recovering flush must return immediately to Flowing"
            );
            assert!(matches!(
                action2,
                PostSlotAction::Keep {
                    need_epoll_out: false,
                    requeue: true,
                    ..
                }
            ));

            // Visit 3: Back in Flowing -> stages equal full 64 KiB quantum!
            tx_log.lock().unwrap().clear();
            let _ = {
                let slot = reactor.slots[idx].as_deref_mut().unwrap();
                H2ReactorCore::<LoopbackMockTransport>::flush_slot_and_finalize(
                    slot,
                    &mut reactor.gather_slab,
                    false,
                    0,
                    clock,
                    &mut tick_tx,
                )
            };
            let sent_flowing: usize = tx_log.lock().unwrap().iter().map(|&(_, n)| n).sum();
            assert_eq!(
                sent_flowing, H2_TLS_PLAINTEXT_BATCH,
                "recovered Flowing slot must continue full 64 KiB quantum"
            );

            // Drain remaining bytes cleanly through the reactor with zero missed wakeups.
            let reader = tokio::spawn(async move {
                let mut rx = Vec::new();
                let dl = Instant::now() + Duration::from_secs(3);
                loop {
                    assert!(Instant::now() < dl);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(50),
                        read_buf(&mut client, &mut rx),
                    )
                    .await;
                    let data_len: usize = parse_h2_frames(&rx)
                        .iter()
                        .filter(|(k, _, sid, _)| *k == frame::DATA && *sid == 1)
                        .map(|(_, _, _, p)| p.len())
                        .sum();
                    if data_len == 180 * 1024 {
                        return data_len;
                    }
                }
            });
            reactor.enqueue_ready(idx, false);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let dl = Instant::now() + Duration::from_secs(3);
            while !reader.is_finished() {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert_eq!(reader.await.unwrap(), 180 * 1024);
            reactor.shutdown_drain();

            // 3. Peer fairness check: a Recovering peer whose residual ciphertext
            //    just finished draining receives the exact same 64 KiB quantum as
            //    an uncongested Flowing peer (eliminating 4x tail unfairness).
            let mut reactor_fair =
                H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (_c1, s1, p1) = tcp_pair().await;
            let (_c2, s2, p2) = tcp_pair().await;
            let fair_log = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
            let mut t1 = LoopbackMockTransport::new(s1);
            t1.tx_log = Some(Arc::clone(&fair_log));
            t1.log_id = 1;
            let mut t2 = LoopbackMockTransport::new(s2);
            t2.tx_log = Some(Arc::clone(&fair_log));
            t2.log_id = 2;
            let (idx1, _) = reactor_fair
                .enroll_one(make_enrolled_mock(&shared, t1, p1), now)
                .unwrap();
            let (idx2, _) = reactor_fair
                .enroll_one(make_enrolled_mock(&shared, t2, p2), now)
                .unwrap();
            for slot_idx in [idx1, idx2] {
                let slot = reactor_fair.slots[slot_idx].as_deref_mut().unwrap();
                slot.core.input.extend_from_slice(&req);
                let _ = slot.core.process_input_with_grace(now, false);
                slot.core.conn.flush_batched();
            }
            // Put slot 2 into Blocked with drained residual ciphertext ready to recover.
            reactor_fair.slots[idx2].as_deref_mut().unwrap().tx_credit = TxCreditState::Blocked;
            reactor_fair.slots[idx2]
                .as_deref_mut()
                .unwrap()
                .stream
                .pending_control = true;

            let fair_clock = BatchClock::capture(reactor_fair.epoch);
            let mut fair_tx = 0usize;
            for slot_idx in [idx1, idx2] {
                let slot = reactor_fair.slots[slot_idx].as_deref_mut().unwrap();
                let _ = H2ReactorCore::<LoopbackMockTransport>::flush_slot_and_finalize(
                    slot,
                    &mut reactor_fair.gather_slab,
                    false,
                    0,
                    fair_clock,
                    &mut fair_tx,
                );
            }
            let sent1: usize = fair_log
                .lock()
                .unwrap()
                .iter()
                .filter(|&&(id, _)| id == 1)
                .map(|&(_, n)| n)
                .sum();
            let sent2: usize = fair_log
                .lock()
                .unwrap()
                .iter()
                .filter(|&&(id, _)| id == 2)
                .map(|&(_, n)| n)
                .sum();
            assert_eq!(sent1, H2_TLS_PLAINTEXT_BATCH);
            assert_eq!(
                sent2, H2_TLS_PLAINTEXT_BATCH,
                "Recovering peer must receive identical 64 KiB quantum to Flowing peer"
            );
            assert_eq!(
                reactor_fair.slots[idx2].as_deref().unwrap().tx_credit,
                TxCreditState::Flowing
            );
            reactor_fair.shutdown_drain();

            // 4. Baseline style pure inline (< 16 KiB) stays permanently in Flowing.
            let calls_base = Arc::new(AtomicUsize::new(0));
            let shared_base = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls_base),
                b"Hello, World!".to_vec(),
            );
            let mut reactor_base =
                H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            let (mut c_base, s_base, p_base) = tcp_pair().await;
            let (idx_b, _) = reactor_base
                .enroll_one(
                    make_enrolled_mock(&shared_base, LoopbackMockTransport::new(s_base), p_base),
                    Instant::now(),
                )
                .unwrap();
            let mut enc_b = Encoder::new();
            let mut req_b = PREFACE.to_vec();
            frame::settings(&mut req_b, &[]);
            req_b.extend_from_slice(&encode_get_request(&mut enc_b, 1, b"/plaintext"));
            write_all(&mut c_base, &req_b).await.unwrap();
            let mut rx_b = Vec::new();
            let dl_b = Instant::now() + Duration::from_secs(2);
            while calls_base.load(Ordering::SeqCst) == 0 || rx_b.is_empty() {
                assert!(Instant::now() < dl_b);
                let _ = drive_once(&mut reactor_base, &mut timer, &mut armed, true).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(10),
                    read_buf(&mut c_base, &mut rx_b),
                )
                .await;
            }
            assert_eq!(
                reactor_base.slots[idx_b].as_deref().unwrap().tx_credit,
                TxCreditState::Flowing,
                "baseline style inline responses must stay permanently in Flowing"
            );
            reactor_base.shutdown_drain();
        });
    }

    #[test]
    fn worker_rx_scratch_loan_return_partial_tails_and_escalation_conservation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"rx-ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            assert_eq!(reactor.rx_input_scratch.capacity(), H2_INPUT_DESIRED_SPARE);

            // 1. Cleanly consumed frames across 2 slots share the single worker
            //    `8 KiB` scratch and leave EVERY slot's `core.input.capacity() == 0`!
            let (mut c1, s1, p1) = tcp_pair().await;
            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx1, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let (idx2, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();

            let mut enc1 = Encoder::new();
            let mut init1 = PREFACE.to_vec();
            frame::settings(&mut init1, &[]);
            init1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/one"));
            write_all(&mut c1, &init1).await.unwrap();

            let mut enc2 = Encoder::new();
            let mut init2 = PREFACE.to_vec();
            frame::settings(&mut init2, &[]);
            init2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/two"));
            write_all(&mut c2, &init2).await.unwrap();

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let dl = Instant::now() + Duration::from_secs(2);
            while calls.load(Ordering::SeqCst) < 2 {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert_eq!(
                reactor.slots[idx1]
                    .as_deref()
                    .unwrap()
                    .core
                    .input
                    .capacity(),
                0,
                "slot 1 must return 8 KiB scratch and retain 0 B capacity after clean RX"
            );
            assert_eq!(
                reactor.slots[idx2]
                    .as_deref()
                    .unwrap()
                    .core
                    .input
                    .capacity(),
                0,
                "slot 2 must return 8 KiB scratch and retain 0 B capacity after clean RX"
            );
            assert!(reactor.rx_input_scratch.is_empty());
            assert_eq!(reactor.rx_input_scratch.capacity(), H2_INPUT_DESIRED_SPARE);

            // 2. Partial frame split across multiple small boundaries (1 B, 5 B
            //    mid 9B frame header, mid payload): retains exact unconsumed tail
            //    while immediately returning the worker's 8 KiB scratch, then drops
            //    back to 0 B capacity once the frame finishes!
            let full_req = encode_get_request(&mut enc1, 3, b"/split-frame");
            assert!(full_req.len() > 11);
            for split_points in [&[1usize, 5, 9][..], &[4, 10][..]] {
                let sid = if split_points[0] == 1 { 3u32 } else { 5u32 };
                let frame_bytes = if sid == 3 {
                    full_req.clone()
                } else {
                    encode_get_request(&mut enc1, sid, b"/split-two")
                };
                let before_calls = calls.load(Ordering::SeqCst);
                let mut pos = 0usize;
                for &cut in split_points {
                    write_all(&mut c1, &frame_bytes[pos..cut]).await.unwrap();
                    pos = cut;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                    let slot = reactor.slots[idx1].as_deref().unwrap();
                    assert_eq!(
                        slot.core.unconsumed_input(),
                        &frame_bytes[..cut],
                        "partial tail at cut={cut} must equal exact unread prefix"
                    );
                    assert!(
                        slot.core.input.capacity() <= H2_INPUT_CAP,
                        "retained tail capacity must stay strictly <= H2_INPUT_CAP"
                    );
                    assert_eq!(
                        reactor.rx_input_scratch.capacity(),
                        H2_INPUT_DESIRED_SPARE,
                        "worker 8 KiB scratch must be returned immediately for small tails"
                    );
                }
                write_all(&mut c1, &frame_bytes[pos..]).await.unwrap();
                let dl_split = Instant::now() + Duration::from_secs(2);
                while calls.load(Ordering::SeqCst) == before_calls {
                    assert!(Instant::now() < dl_split);
                    let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                    tokio::task::yield_now().await;
                }
                let slot = reactor.slots[idx1].as_deref().unwrap();
                assert_eq!(
                    slot.core.input.capacity(),
                    0,
                    "slot input must return to 0 B capacity as soon as partial frame finishes"
                );
                assert_eq!(reactor.rx_input_scratch.capacity(), H2_INPUT_DESIRED_SPARE);
            }

            // 3. Escalation conservation: send a slow path POST (triggers escalation)
            //    followed immediately by the first 5 bytes of a pipelined GET frame,
            //    then send the remaining bytes after escalation to Tokio Driver!
            let post_req = {
                let mut blk = Vec::new();
                enc2.encode(
                    [
                        (&b":method"[..], &b"POST"[..]),
                        (&b":scheme"[..], &b"http"[..]),
                        (&b":authority"[..], &b"localhost"[..]),
                        (&b":path"[..], &b"/slow-post"[..]),
                    ]
                    .into_iter(),
                    &mut blk,
                );
                let mut out = Vec::new();
                frame::headers(&mut out, 3, &blk, true, 16_384);
                out
            };
            let pipelined_get = encode_get_request(&mut enc2, 5, b"/after-escalate");
            let mut esc_wire = post_req;
            esc_wire.extend_from_slice(&pipelined_get[..5]);
            write_all(&mut c2, &esc_wire).await.unwrap();
            let dl_esc = Instant::now() + Duration::from_secs(2);
            while reactor.escalations == 0 {
                assert!(Instant::now() < dl_esc);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert!(reactor.rx_input_scratch.is_empty());
            assert_eq!(reactor.rx_input_scratch.capacity(), H2_INPUT_DESIRED_SPARE);
            // Send the remaining suffix of stream 5 to the escalated Tokio Driver!
            write_all(&mut c2, &pipelined_get[5..]).await.unwrap();
            let mut rx2 = Vec::new();
            let dl_tok = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(Instant::now() < dl_tok);
                let _ =
                    tokio::time::timeout(Duration::from_millis(50), read_buf(&mut c2, &mut rx2))
                        .await;
                let has_s5 = parse_h2_frames(&rx2).iter().any(|(k, f, sid, _)| {
                    *k == frame::DATA && (*f & frame::END_STREAM) != 0 && *sid == 5
                });
                if has_s5 {
                    break;
                }
            }
            assert!(
                parse_h2_frames(&rx2)
                    .iter()
                    .any(|(k, f, sid, p)| *k == frame::DATA
                        && (*f & frame::END_STREAM) != 0
                        && *sid == 5
                        && p == b"rx-ok"),
                "escalated Tokio Driver must receive exact partial frame tail for stream 5"
            );

            drop(c1);
            drop(c2);
            reactor.shutdown_drain();
        });
    }

    #[test]
    fn worker_route_memo_shared_across_reactor_slots_with_zero_per_conn_l1() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let shared = make_shared(
                "{\n access_log off\n}\nhttp://localhost:8443 {\n module fast\n}\n",
                Arc::clone(&calls),
                b"route-ok".to_vec(),
            );
            let mut reactor = H2ReactorCore::<LoopbackMockTransport>::new_detached(16).unwrap();
            assert!(reactor.worker_route_memo.is_none());

            let (mut c1, s1, p1) = tcp_pair().await;
            let (mut c2, s2, p2) = tcp_pair().await;
            let (idx1, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s1), p1),
                    Instant::now(),
                )
                .unwrap();
            let (idx2, _) = reactor
                .enroll_one(
                    make_enrolled_mock(&shared, LoopbackMockTransport::new(s2), p2),
                    Instant::now(),
                )
                .unwrap();

            // Single URI on slot 1 stays in per conn L0 -> worker_route_memo stays None!
            let mut enc1 = Encoder::new();
            let mut w1 = PREFACE.to_vec();
            frame::settings(&mut w1, &[]);
            w1.extend_from_slice(&encode_get_request(&mut enc1, 1, b"/u0"));
            write_all(&mut c1, &w1).await.unwrap();

            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut armed = None;
            let dl = Instant::now() + Duration::from_secs(2);
            while calls.load(Ordering::SeqCst) < 1 {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert!(
                reactor.worker_route_memo.is_none(),
                "single URI traffic must never allocate WorkerRouteMemo"
            );

            // Second distinct URI on slot 1 promotes to ONE shared WorkerRouteMemo on reactor!
            write_all(&mut c1, &encode_get_request(&mut enc1, 3, b"/u1"))
                .await
                .unwrap();
            while calls.load(Ordering::SeqCst) < 2 {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert!(
                reactor.worker_route_memo.is_some(),
                "rotating URIs must populate shared worker owned WorkerRouteMemo"
            );
            assert!(
                reactor.slots[idx1]
                    .as_deref()
                    .unwrap()
                    .core
                    .route_memo
                    .is_multi_route()
            );

            // Slot 2 sends the exact same rotating URIs and hits the worker owned memo!
            let mut enc2 = Encoder::new();
            let mut w2 = PREFACE.to_vec();
            frame::settings(&mut w2, &[]);
            w2.extend_from_slice(&encode_get_request(&mut enc2, 1, b"/u0"));
            w2.extend_from_slice(&encode_get_request(&mut enc2, 3, b"/u1"));
            write_all(&mut c2, &w2).await.unwrap();
            while calls.load(Ordering::SeqCst) < 4 {
                assert!(Instant::now() < dl);
                let _ = drive_once(&mut reactor, &mut timer, &mut armed, true).await;
                tokio::task::yield_now().await;
            }
            assert!(
                reactor.slots[idx2]
                    .as_deref()
                    .unwrap()
                    .core
                    .route_memo
                    .is_multi_route()
            );

            drop(c1);
            drop(c2);
            reactor.shutdown_drain();
        });
    }
}
