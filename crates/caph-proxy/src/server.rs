//! Accepting connections and serving requests on them.
//!
//! An accept loop ([`accept_on`], started by [`Listeners`](crate::listeners))
//! admits each connection and spawns [`serve_connection`]: read a head, route
//! it, run the matching handler, log it, and loop while keep-alive allows.
//! Routing walks the site's routes in file order; `rewrite` changes the path
//! and keeps walking, and the first other match answers.

use std::{
    any::Any,
    cell::RefCell,
    future::Future,
    io,
    net::SocketAddr,
    ops::Range,
    os::fd::AsRawFd,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::Poll,
    time::{Duration, Instant},
};

use caph_config::{Handler, RequestVars, ServerTimeouts};
#[cfg(test)]
use caph_http::uri::ParsedTarget;
use caph_http::{
    buf::RecvBuf,
    h1::{Framing, Limits, Version},
    io::{Either, race, shutdown},
    uri::TargetForm,
};
use caph_obs::tasks::{self, Heartbeat, State};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot, watch},
};

use crate::{
    admission::Admitted,
    conn::{
        BufferedBody, BufferedBodyError, Client, HeadRead, Quiet, QuietState, Stream,
        authority_port, deadline_after, host_without_port, quiet_before_lazy_opt, same_authority,
        valid_authority,
    },
    downstream::{ConnInfo, Downstream, Next, Protocol},
    files,
    forward::{self, Outcome, Request},
    h1_turn::{
        FastHostCache, SyncTurnCtx, SyncTurnOutcome, format_h1_module_head, run_sync_h1_turn,
        with_turn_scratch,
    },
    local::{self, Local},
    module::{self, Module, ModuleHeaders, ModuleRequest, PooledModuleScratch},
    ratelimit,
    runtime::{Runtime, Shared},
    slow::RateWatch,
    supervise::{BACKOFF, LOOP_BUDGET, TICK},
    tls_admission::{
        TLS_ACCEPT_QUANTUM, TLS_PRESSURE_CLIENT_HELLO_TIMEOUT, TlsAdmission, TlsClientQuota,
        TlsPendingGate, TlsPendingPermit,
    },
    workers::{
        HandedOffConn, PeerTlsReservation, WorkerBalance, WorkerCmd, WorkerConnGuard,
        WorkerListenerSpec, advance_probe_cursor,
    },
};

/// Bounds graceful close and error-rejection writes so a stalled peer cannot
/// pin tasks, admission slots, or shutdown drain until TCP RTO
/// (RFC 8446 section 6.1).
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum accepted TCP sockets drained in a single root-poller or `accept_on`
/// poll tick, staying strictly below Tokio's 128-unit coop budget so accept
/// bursts never starve active connection tasks or sibling listening ports.
const ACCEPT_BATCH: usize = 64;
/// Backoff after a non-transient accept error (e.g. `EMFILE` / `ENFILE`).
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(100);
/// Healthy runtime window after which a worker accept loop resets crash backoff.
const ACCEPT_CRASH_STABLE: Duration = Duration::from_secs(10 * 60);
/// Completed keep-alive requests required before `serve_plain` promotes a plain
/// HTTP/1.1 connection into the worker's `PlainH1Reactor` epoll slab. Keeps
/// short-lived connections (such as 10-request `limited-conn`) on compact Tokio
/// without `into_std()`/`epoll_ctl` churn while steady connections promote and
/// capture the full reactor win.
pub(crate) const REACTOR_PROMOTE_AFTER_REQS: u32 = 16;

/// RAII counter for `Shared::connections` and optional per worker load slot:
/// increments on accept/spawn (closing the accept to TLS handshake drain
/// window) and decrements on drop, including on task unwind or parked registry
/// teardown.
pub(crate) struct ConnGuard {
    shared: Arc<Shared>,
    _worker: Option<WorkerConnGuard>,
}

impl ConnGuard {
    pub(crate) fn new(shared: Arc<Shared>) -> ConnGuard {
        Self::with_worker(shared, None)
    }

    pub(crate) fn with_worker(shared: Arc<Shared>, worker: Option<WorkerConnGuard>) -> ConnGuard {
        shared.connections.fetch_add(1, Ordering::Relaxed);
        ConnGuard {
            shared,
            _worker: worker,
        }
    }

    pub(crate) fn attach_worker(&mut self, worker: WorkerConnGuard) {
        debug_assert!(
            self._worker.is_none(),
            "ConnGuard already holds a WorkerConnGuard"
        );
        self._worker = Some(worker);
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.shared.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Tracks whether `TCP_NODELAY` configured on the listening socket is
/// inherited by accepted sockets (standard Linux behavior), verified once on
/// the first accepted connection with a safe per-accept fallback if not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InheritedOpt {
    Unchecked,
    Inherited,
    Fallback,
}

/// Applies inheritable socket options and caches `local_port` once per
/// listening socket instead of calling `setsockopt` / `getsockname` on every
/// accepted connection.
fn configure_listener_opts(listener: &TcpListener, port: u16) -> (u16, InheritedOpt, bool) {
    let local_port = listener.local_addr().ok().map_or(port, |a| a.port());
    let fd = listener.as_raw_fd();
    let nodelay = if caph_sys::set_tcp_nodelay(fd, true).is_ok() {
        InheritedOpt::Unchecked
    } else {
        InheritedOpt::Fallback
    };
    let user_timeout_inherited =
        caph_sys::set_tcp_user_timeout(fd, caph_sys::DEFAULT_TCP_USER_TIMEOUT).is_ok();
    let _ = caph_sys::set_tcp_notsent_lowat(fd, caph_sys::DEFAULT_TCP_NOTSENT_LOWAT);
    (local_port, nodelay, user_timeout_inherited)
}

#[inline]
fn is_transient_accept_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}

#[cold]
#[inline(never)]
fn warn_accept_error(port: u16, e: &io::Error) {
    caph_obs::warn!("accept on port {port} failed: {e}");
}

#[cold]
#[inline(never)]
fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    let msg = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(non-string panic payload)".to_owned());
    if let Err(nested) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        drop(payload);
    })) {
        std::mem::forget(nested);
    }
    msg
}

#[inline]
fn apply_accepted_socket_opts(
    stream: &tokio::net::TcpStream,
    nodelay: &mut InheritedOpt,
    user_timeout_inherited: bool,
) {
    match *nodelay {
        InheritedOpt::Inherited => {}
        InheritedOpt::Fallback => {
            let _ = stream.set_nodelay(true);
        }
        InheritedOpt::Unchecked => {
            if stream.nodelay().ok() == Some(true) {
                *nodelay = InheritedOpt::Inherited;
            } else {
                let _ = stream.set_nodelay(true);
                *nodelay = InheritedOpt::Fallback;
            }
        }
    }
    if !user_timeout_inherited {
        let _ =
            caph_sys::set_tcp_user_timeout(stream.as_raw_fd(), caph_sys::DEFAULT_TCP_USER_TIMEOUT);
    }
}

/// Result of attempting admission time one hop handoff for a freshly accepted
/// TCP socket.
enum HandoffOutcome {
    HandedOff,
    ServeLocal {
        stream: tokio::net::TcpStream,
        admitted: Admitted,
        conn: ConnGuard,
        local_tls_permit: Option<TlsPendingPermit>,
    },
    Dropped,
}

#[allow(clippy::too_many_arguments)]
fn try_handoff_accepted(
    balance: &WorkerBalance,
    worker_index: usize,
    probe_cursor: &mut usize,
    shared: &Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    is_tls: bool,
    accepted_at: Instant,
    admitted: Admitted,
    mut conn: ConnGuard,
    local_tls_permit: Option<TlsPendingPermit>,
    tls_client_quota: Option<TlsClientQuota>,
    nodelay: &mut InheritedOpt,
    user_timeout_inherited: bool,
) -> HandoffOutcome {
    let Some(target_idx) = balance.select_handoff_target_excluding_reserved(
        worker_index,
        *probe_cursor,
        is_tls,
        usize::from(local_tls_permit.is_some()),
    ) else {
        return HandoffOutcome::ServeLocal {
            stream,
            admitted,
            conn,
            local_tls_permit,
        };
    };
    advance_probe_cursor(probe_cursor, balance.len());
    let target = balance.slot(target_idx);

    // Reserve a channel slot BEFORE deregistering `stream` via `into_std()` so
    // sending is infallible with zero `EPOLL_CTL_DEL`/`EPOLL_CTL_ADD` rollback.
    let Ok(send_permit) = target.try_reserve() else {
        return HandoffOutcome::ServeLocal {
            stream,
            admitted,
            conn,
            local_tls_permit,
        };
    };

    // Reserve target Stage 1 TLS permit (and per-client quota if enabled)
    // before deregistering `stream` so target never exceeds its caps.
    let target_tls_permit = if is_tls {
        let Ok(permit) = target
            .tls_admission()
            .try_acquire_pending_for(tls_client_quota)
        else {
            return HandoffOutcome::ServeLocal {
                stream,
                admitted,
                conn,
                local_tls_permit,
            };
        };
        Some(permit)
    } else {
        None
    };

    // Apply inheritable socket options on the fd before deregistering from the
    // source reactor (zero syscalls on Linux once inherited).
    apply_accepted_socket_opts(&stream, nodelay, user_timeout_inherited);

    // Cleanly deregister from the source worker's epoll reactor before moving
    // the raw nonblocking socket to the target worker's runtime.
    let Ok(std_stream) = stream.into_std() else {
        return HandoffOutcome::Dropped;
    };

    // Reserve target load slot and attach it to `conn` before sending so
    // concurrent accepts observe the updated load immediately and `conn` owns
    // both `shared.connections` and `target.active_conns` across handoff.
    conn.attach_worker(target.acquire_conn());

    let msg = HandedOffConn {
        shared: Arc::clone(shared),
        stream: std_stream,
        peer,
        port,
        local_port,
        is_tls,
        accepted_at,
        admitted,
        conn,
        tls_permit: target_tls_permit,
    };

    send_permit.send(msg);
    drop(local_tls_permit);
    HandoffOutcome::HandedOff
}

#[cfg(test)]
pub(crate) enum TestHandoffResult {
    HandedOff,
    ServeLocal {
        stream: tokio::net::TcpStream,
        admitted: Admitted,
        conn: ConnGuard,
        local_tls_permit: Option<TlsPendingPermit>,
    },
    Dropped,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn test_try_handoff_accepted(
    balance: &WorkerBalance,
    worker_index: usize,
    probe_cursor: &mut usize,
    shared: &Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    is_tls: bool,
    accepted_at: Instant,
    admitted: Admitted,
    conn: ConnGuard,
    local_tls_permit: Option<TlsPendingPermit>,
    tls_client_quota: Option<TlsClientQuota>,
) -> TestHandoffResult {
    let mut nodelay = InheritedOpt::Inherited;
    match try_handoff_accepted(
        balance,
        worker_index,
        probe_cursor,
        shared,
        stream,
        peer,
        port,
        local_port,
        is_tls,
        accepted_at,
        admitted,
        conn,
        local_tls_permit,
        tls_client_quota,
        &mut nodelay,
        true,
    ) {
        HandoffOutcome::HandedOff => TestHandoffResult::HandedOff,
        HandoffOutcome::ServeLocal {
            stream,
            admitted,
            conn,
            local_tls_permit,
        } => TestHandoffResult::ServeLocal {
            stream,
            admitted,
            conn,
            local_tls_permit,
        },
        HandoffOutcome::Dropped => TestHandoffResult::Dropped,
    }
}

/// Spawns a handed off connection directly on the target worker runtime
/// without ever re forwarding (strictly one hop maximum).
///
/// Already-accepted sockets are ALWAYS spawned even when `shared.is_shutting_down()`
/// is true: they were removed from the kernel listen backlog and counted in
/// `shared.connections` on the accepting worker, so serving and closing them
/// with `Connection: close` preserves zero-downtime `SIGTERM` / `caph upgrade`.
fn spawn_handed_off(conn: HandedOffConn, tls_admission: &Arc<TlsAdmission>) {
    let HandedOffConn {
        shared,
        stream,
        peer,
        port,
        local_port,
        is_tls,
        accepted_at,
        admitted,
        conn,
        tls_permit,
    } = conn;
    let tls_ctx = if is_tls {
        let Some(permit) = tls_permit else {
            return;
        };
        Some((Arc::clone(tls_admission), permit, accepted_at))
    } else {
        None
    };
    let Ok(stream) = tokio::net::TcpStream::from_std(stream) else {
        return;
    };
    spawn_admitted(
        &shared, stream, peer, port, local_port, admitted, conn, tls_ctx,
    );
}

/// Phase 1 handoff budgets: reserve half of `ACCEPT_BATCH` when local
/// listeners exist and half of `TLS_ACCEPT_QUANTUM` when an unpaused local TLS
/// listener exists so handed-off TLS bursts never starve local TLS accepts;
/// Phase 3 reclaims unused budget up to the full caps.
#[inline]
fn phase1_handoff_limits(listener_count: usize, has_local_tls: bool) -> (usize, usize) {
    let total_limit = if listener_count == 0 {
        ACCEPT_BATCH
    } else {
        ACCEPT_BATCH / 2
    };
    let tls_limit = if has_local_tls {
        TLS_ACCEPT_QUANTUM / 2
    } else {
        TLS_ACCEPT_QUANTUM
    };
    (total_limit, tls_limit)
}

/// Drains handed off TCP connections up to `total_limit` (stopping if
/// `tls_accepted` reaches `tls_limit`) and returns `true` if draining
/// stopped on a budget cap rather than observing `Poll::Pending` or closure.
#[allow(clippy::too_many_arguments)]
fn drain_handoff_rx(
    cx: &mut std::task::Context<'_>,
    handoff_rx: &mut mpsc::Receiver<HandedOffConn>,
    handoff_open: &mut bool,
    tls_admission: &Arc<TlsAdmission>,
    accepted_total: &mut usize,
    tls_accepted: &mut usize,
    total_limit: usize,
    tls_limit: usize,
) -> bool {
    while *accepted_total < total_limit {
        if *tls_accepted >= tls_limit {
            return true;
        }
        match handoff_rx.poll_recv(cx) {
            Poll::Ready(Some(conn)) => {
                let is_tls = conn.is_tls;
                spawn_handed_off(conn, tls_admission);
                *accepted_total += 1;
                if is_tls {
                    *tls_accepted += 1;
                }
            }
            Poll::Ready(None) => {
                *handoff_open = false;
                return false;
            }
            Poll::Pending => return false,
        }
    }
    true
}

/// Spawns an already-admitted TCP connection whose `Admitted` and `ConnGuard`
/// (with any owning `WorkerConnGuard`) were created at accept time.
#[allow(clippy::too_many_arguments)]
fn spawn_admitted(
    shared: &Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    tls: Option<(Arc<TlsAdmission>, TlsPendingPermit, Instant)>,
) {
    let shared = Arc::clone(shared);
    // Both guards live across handshake, active serving, and idle parking so
    // neither admission, worker load accounting, nor shutdown drain leaks.
    if let Some((tls_admission, pending_permit, accepted_at)) = tls {
        tokio::spawn(async move {
            handshake_then_serve(
                shared,
                stream,
                peer,
                port,
                local_port,
                admitted,
                conn,
                tls_admission,
                pending_permit,
                accepted_at,
            )
            .await;
        });
    } else {
        // Mirror `idle.rs`: keep the spawned Tokio task shell compact and box
        // the connection future once inside the task.
        tokio::spawn(async move {
            let serve = serve_plain(shared, stream, peer, port, local_port, admitted, conn, None);
            Box::pin(serve).await
        });
    }
}

/// General admission + optional per-client TLS pending quota check + local
/// spawn for the non-worker fallback `accept_on_with_tls_admission` loop.
#[allow(clippy::too_many_arguments)]
fn admit_and_spawn_local(
    shared: &Arc<Shared>,
    runtime: &mut Arc<Runtime>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    tls: Option<(Arc<TlsAdmission>, TlsPendingPermit, Instant)>,
    nodelay: &mut InheritedOpt,
    user_timeout_inherited: bool,
) {
    if runtime.generation != shared.generation() {
        *runtime = shared.current();
    }
    let global = &runtime.config.global;
    let caps = shared.admission.caps(global);
    let exempt = global.trusts(peer.ip());
    let Ok(admitted) = shared.admission.admit(peer.ip(), caps, exempt) else {
        return; // dropping `stream` closes it unread and drops any `TlsPendingPermit`
    };
    let tls = match tls {
        Some((tls_admission, mut pending_permit, accepted_at)) => {
            if let Some(quota) =
                TlsClientQuota::from_per_client_limit(peer.ip(), caps.per_client, exempt)
                && let Err(enforced_cap) =
                    tls_admission.bind_pending_client(&mut pending_permit, quota)
            {
                drop(pending_permit);
                tls_admission.record_client_pending_refused(quota.client, enforced_cap);
                return;
            }
            Some((tls_admission, pending_permit, accepted_at))
        }
        None => None,
    };
    apply_accepted_socket_opts(&stream, nodelay, user_timeout_inherited);
    let conn = ConnGuard::new(Arc::clone(shared));
    spawn_admitted(shared, stream, peer, port, local_port, admitted, conn, tls);
}

/// One listening TCP socket polled directly inside a worker runtime's
/// `block_on` root future, preserving `caph_obs::tasks` heartbeats and crash
/// backoff supervision without sitting behind connection tasks in Tokio's FIFO
/// `core.tasks` queue.
struct WorkerListener {
    id: u64,
    shared: Arc<Shared>,
    runtime: Arc<Runtime>,
    listener: Arc<TcpListener>,
    port: u16,
    local_port: u16,
    tls: bool,
    nodelay: InheritedOpt,
    user_timeout_inherited: bool,
    task: Arc<tasks::Task>,
    beat: Heartbeat,
    paused_until: Option<tokio::time::Instant>,
    /// True only while paused for crash backoff (`State::Restarting`); false
    /// during normal running and `ACCEPT_ERR_BACKOFF` (`State::Running`).
    crashed: bool,
    crash_attempt: usize,
    started_at: Instant,
    stop_rx: watch::Receiver<bool>,
    stop_fut: Pin<Box<dyn Future<Output = ()> + Send>>,
    shutdown_fut: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl WorkerListener {
    fn new(worker_index: usize, spec: WorkerListenerSpec) -> Self {
        let (local_port, nodelay, user_timeout_inherited) =
            configure_listener_opts(&spec.listener, spec.port);
        let runtime = spec.shared.current();
        let name = format!("accept :{} w{worker_index}", spec.port);
        let task = tasks::register(name, LOOP_BUDGET);
        let beat = task.heartbeat();
        let stop_rx = spec.stop;
        let mut stop_fut_rx = stop_rx.clone();
        let mut shutdown_rx = spec.shared.shutdown_signal();
        let stop_fut = Box::pin(async move { until_set(&mut stop_fut_rx).await });
        let shutdown_fut = Box::pin(async move { until_set(&mut shutdown_rx).await });
        WorkerListener {
            id: spec.id,
            shared: spec.shared,
            runtime,
            listener: spec.listener,
            port: spec.port,
            local_port,
            tls: spec.tls,
            nodelay,
            user_timeout_inherited,
            task,
            beat,
            paused_until: None,
            crashed: false,
            crash_attempt: 0,
            started_at: Instant::now(),
            stop_rx,
            stop_fut,
            shutdown_fut,
        }
    }

    fn stop_task(&self) {
        self.task.set_state(State::Stopped);
    }

    #[cold]
    #[inline(never)]
    fn record_crash(&mut self, payload: Box<dyn Any + Send>) {
        if self.started_at.elapsed() >= ACCEPT_CRASH_STABLE {
            self.crash_attempt = 0;
        }
        let wait = BACKOFF[self.crash_attempt.min(BACKOFF.len() - 1)];
        self.crash_attempt += 1;
        let message = panic_payload_message(payload);
        self.task.crashed(&message);
        caph_obs::trace::anomaly(
            caph_obs::trace::Blame::Ours,
            &format!("task crashed: {}", self.task.name()),
            &format!("{message}; restarting in {}s", wait.as_secs()),
            None,
        );
        self.paused_until = Some(tokio::time::Instant::now() + wait);
        self.crashed = true;
    }
}

fn handle_worker_listener_tick(
    entry: &mut WorkerListener,
    now: tokio::time::Instant,
    beat_due: bool,
) {
    if let Some(until) = entry.paused_until
        && now >= until
    {
        entry.paused_until = None;
        if entry.crashed {
            entry.crashed = false;
            entry.started_at = Instant::now();
            entry.task.set_state(State::Running);
        }
    }
    if beat_due && !entry.crashed {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            entry.beat.beat();
        }));
        if let Err(payload) = res {
            entry.record_crash(payload);
        }
    }
}

fn register_worker_listener_with(
    worker_index: usize,
    port: u16,
    ready: oneshot::Sender<()>,
    listeners: &mut Vec<WorkerListener>,
    build: impl FnOnce() -> WorkerListener,
) {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(build)) {
        Ok(entry) => {
            listeners.push(entry);
            let _ = ready.send(());
        }
        Err(payload) => {
            let message = panic_payload_message(payload);
            caph_obs::trace::anomaly(
                caph_obs::trace::Blame::Ours,
                &format!("task crashed: accept :{port} w{worker_index}"),
                &message,
                None,
            );
        }
    }
}

fn poll_listener_stop_or_shutdown(
    entry: &mut WorkerListener,
    cx: &mut std::task::Context<'_>,
) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        entry.stop_fut.as_mut().poll(cx).is_ready()
            || entry.shutdown_fut.as_mut().poll(cx).is_ready()
    })) {
        Ok(done) => done,
        Err(payload) => {
            entry.record_crash(payload);
            let mut stop_rx = entry.stop_rx.clone();
            let mut shutdown_rx = entry.shared.shutdown_signal();
            entry.stop_fut = Box::pin(async move { until_set(&mut stop_rx).await });
            entry.shutdown_fut = Box::pin(async move { until_set(&mut shutdown_rx).await });
            false
        }
    }
}

/// State machine for a persistent pinned `tokio::time::Sleep` in accept loops.
///
/// Tracks an explicit `due_now` deadline whenever `reset(due)` + `poll(cx)`
/// immediately returns `Poll::Ready(())` so the next poll ALWAYS processes
/// expiration (`next_beat` advance / `paused_until` clear) instead of dropping
/// `armed` to `None` and spinning in a 100% CPU livelock.
struct AcceptTimer {
    armed: Option<tokio::time::Instant>,
    due_now: Option<tokio::time::Instant>,
}

impl AcceptTimer {
    fn new(armed: Option<tokio::time::Instant>) -> Self {
        Self {
            armed,
            due_now: None,
        }
    }

    fn clear(&mut self) {
        self.armed = None;
        self.due_now = None;
    }

    fn poll_expired(
        &mut self,
        timer: Pin<&mut tokio::time::Sleep>,
        cx: &mut std::task::Context<'_>,
    ) -> Option<tokio::time::Instant> {
        if let Some(due) = self.due_now.take() {
            return Some(due);
        }
        let due = self.armed?;
        if timer.poll(cx).is_ready() {
            self.armed = None;
            Some(due)
        } else {
            None
        }
    }

    /// Arms `timer` for `due` unless already armed at that exact instant.
    /// Returns `true` when `due` already elapsed (recording `due_now` so the
    /// next poll processes expiry cleanly).
    fn rearm(
        &mut self,
        mut timer: Pin<&mut tokio::time::Sleep>,
        due: tokio::time::Instant,
        cx: &mut std::task::Context<'_>,
    ) -> bool {
        if self.armed == Some(due) {
            return false;
        }
        timer.as_mut().reset(due);
        self.armed = Some(due);
        if timer.poll(cx).is_ready() {
            self.armed = None;
            self.due_now = Some(due);
            true
        } else {
            false
        }
    }
}

/// Worker-wide per-poll-tick accept and transient error budget across all
/// listeners on a worker (`ACCEPT_BATCH` total, `TLS_ACCEPT_QUANTUM` TLS),
/// preventing abort storms across `M` listening ports from scaling per-tick
/// root work linearly with `M` or starving plain HTTP listeners.
struct AcceptTickBudget {
    accepted_total: usize,
    tls_accepted: usize,
    transient_errs_total: usize,
    tls_transient_errs: usize,
    tls_saturated: bool,
    tls_quantum_hit: bool,
    transient_budget_hit: bool,
}

impl AcceptTickBudget {
    fn new(accepted_total: usize, tls_accepted: usize) -> Self {
        Self {
            accepted_total,
            tls_accepted,
            transient_errs_total: 0,
            tls_transient_errs: 0,
            tls_saturated: false,
            tls_quantum_hit: false,
            transient_budget_hit: false,
        }
    }

    #[inline]
    fn can_continue_tick(&mut self) -> bool {
        if self.accepted_total >= ACCEPT_BATCH {
            return false;
        }
        if self.transient_errs_total >= ACCEPT_BATCH {
            self.transient_budget_hit = true;
            return false;
        }
        true
    }

    #[inline]
    fn can_poll_listener(&mut self, is_tls: bool) -> bool {
        if !self.can_continue_tick() {
            return false;
        }
        if is_tls {
            if self.tls_saturated {
                return false;
            }
            if self.tls_accepted >= TLS_ACCEPT_QUANTUM {
                self.tls_quantum_hit = true;
                return false;
            }
            if self.tls_transient_errs >= TLS_ACCEPT_QUANTUM {
                self.transient_budget_hit = true;
                return false;
            }
        }
        true
    }

    #[inline]
    fn record_accepted(&mut self, is_tls: bool) {
        self.accepted_total += 1;
        if is_tls {
            self.tls_accepted += 1;
        }
    }

    #[inline]
    fn record_transient_err(&mut self, is_tls: bool) -> bool {
        self.transient_errs_total += 1;
        if is_tls {
            self.tls_transient_errs += 1;
        }
        if self.transient_errs_total >= ACCEPT_BATCH
            || (is_tls && self.tls_transient_errs >= TLS_ACCEPT_QUANTUM)
        {
            self.transient_budget_hit = true;
            false
        } else {
            true
        }
    }

    #[inline]
    fn needs_repoll(&self) -> bool {
        self.accepted_total >= ACCEPT_BATCH
            || self.transient_budget_hit
            || (self.tls_quantum_hit && !self.tls_saturated)
    }
}

/// Worker `block_on` root future: multiplexes dynamic listener add/remove
/// commands, graceful shutdown, and bounded-batch TCP accepts directly in the
/// root future so Tokio's `current_thread` scheduler polls acceptors every
/// `event_interval` (61 tasks) ahead of `core.tasks`.
pub(crate) async fn run_worker_accept_root(
    worker_index: usize,
    cmd_rx: mpsc::UnboundedReceiver<WorkerCmd>,
    stopped: oneshot::Receiver<()>,
    balance: Arc<WorkerBalance>,
    handoff_rx: mpsc::Receiver<HandedOffConn>,
) {
    run_worker_accept_root_with_tick(worker_index, cmd_rx, stopped, balance, handoff_rx, TICK)
        .await;
}

/// Delay before retrying a failed per-worker `PlainH1Reactor` creation or
/// post-panic rebuild so transient fd pressure never permanently disables the
/// reactor.
const REACTOR_REBUILD_BACKOFF: Duration = Duration::from_secs(1);

#[allow(clippy::too_many_arguments)]
fn drive_or_rebuild_h1_reactor(
    worker_index: usize,
    h1_reactor: &mut Option<crate::h1_reactor::PlainH1Reactor>,
    reactor_rebuild_at: &mut Option<tokio::time::Instant>,
    mut reactor_timer: Pin<&mut tokio::time::Sleep>,
    reactor_timer_armed: &mut Option<tokio::time::Instant>,
    cx: &mut std::task::Context<'_>,
    backoff: Duration,
    build: impl FnOnce() -> io::Result<crate::h1_reactor::PlainH1Reactor>,
) -> bool {
    let mut more_ready = false;
    if h1_reactor.is_none() {
        if let Some(retry_at) = *reactor_rebuild_at {
            let now = tokio::time::Instant::now();
            if now >= retry_at {
                *reactor_timer_armed = None;
                match build() {
                    Ok(fresh) => {
                        *h1_reactor = Some(fresh);
                        *reactor_rebuild_at = None;
                        more_ready = true;
                    }
                    Err(e) => {
                        caph_obs::warn!(
                            "worker {worker_index} plain H1 reactor rebuild failed: {e}"
                        );
                        let next = now + backoff;
                        *reactor_rebuild_at = Some(next);
                        reactor_timer.as_mut().reset(next);
                        *reactor_timer_armed = Some(next);
                        if reactor_timer.as_mut().poll(cx).is_ready() {
                            *reactor_timer_armed = None;
                            more_ready = true;
                        }
                    }
                }
            } else {
                let need_reset = match *reactor_timer_armed {
                    None => true,
                    Some(armed) => retry_at < armed,
                };
                if need_reset {
                    reactor_timer.as_mut().reset(retry_at);
                    *reactor_timer_armed = Some(retry_at);
                }
                if reactor_timer.as_mut().poll(cx).is_ready() {
                    *reactor_timer_armed = None;
                    more_ready = true;
                }
            }
        }
        return more_ready;
    }

    if let Some(reactor) = h1_reactor.as_mut() {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reactor.poll_drive(cx, reactor_timer.as_mut(), reactor_timer_armed)
        })) {
            Ok(true) => more_ready = true,
            Ok(false) => {}
            Err(payload) => {
                let message = panic_payload_message(payload);
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Ours,
                    &format!("task crashed: h1_reactor w{worker_index}"),
                    &message,
                    None,
                );
                *reactor_timer_armed = None;
                if let Some(mut old) = h1_reactor.take()
                    && let Err(nested) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            old.shutdown_drain();
                            drop(old);
                        }))
                {
                    std::mem::forget(nested);
                }
                match build() {
                    Ok(fresh) => {
                        *h1_reactor = Some(fresh);
                        *reactor_rebuild_at = None;
                        more_ready = true;
                    }
                    Err(e) => {
                        caph_obs::warn!(
                            "worker {worker_index} plain H1 reactor rebuild failed: {e}"
                        );
                        let retry_at = tokio::time::Instant::now() + backoff;
                        *reactor_rebuild_at = Some(retry_at);
                        reactor_timer.as_mut().reset(retry_at);
                        *reactor_timer_armed = Some(retry_at);
                        if reactor_timer.as_mut().poll(cx).is_ready() {
                            *reactor_timer_armed = None;
                            more_ready = true;
                        }
                    }
                }
            }
        }
    }
    more_ready
}

#[allow(clippy::too_many_arguments)]
fn drive_or_rebuild_h2_reactor(
    worker_index: usize,
    h2_reactor: &mut Option<crate::h2::reactor::H2KtlsReactor>,
    reactor_rebuild_at: &mut Option<tokio::time::Instant>,
    mut reactor_timer: Pin<&mut tokio::time::Sleep>,
    reactor_timer_armed: &mut Option<tokio::time::Instant>,
    cx: &mut std::task::Context<'_>,
    backoff: Duration,
    no_accept_or_timer_due: bool,
    build: impl FnOnce() -> io::Result<crate::h2::reactor::H2KtlsReactor>,
) -> bool {
    let mut more_ready = false;
    if h2_reactor.is_none() {
        if let Some(retry_at) = *reactor_rebuild_at {
            let now = tokio::time::Instant::now();
            if now >= retry_at {
                *reactor_timer_armed = None;
                match build() {
                    Ok(fresh) => {
                        *h2_reactor = Some(fresh);
                        *reactor_rebuild_at = None;
                        more_ready = true;
                    }
                    Err(e) => {
                        caph_obs::warn!(
                            "worker {worker_index} H2 kTLS reactor rebuild failed: {e}"
                        );
                        let next = now + backoff;
                        *reactor_rebuild_at = Some(next);
                        reactor_timer.as_mut().reset(next);
                        *reactor_timer_armed = Some(next);
                        if reactor_timer.as_mut().poll(cx).is_ready() {
                            *reactor_timer_armed = None;
                            more_ready = true;
                        }
                    }
                }
            } else {
                let need_reset = match *reactor_timer_armed {
                    None => true,
                    Some(armed) => retry_at < armed,
                };
                if need_reset {
                    reactor_timer.as_mut().reset(retry_at);
                    *reactor_timer_armed = Some(retry_at);
                }
                if reactor_timer.as_mut().poll(cx).is_ready() {
                    *reactor_timer_armed = None;
                    more_ready = true;
                }
            }
        }
        return more_ready;
    }

    if let Some(reactor) = h2_reactor.as_mut() {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reactor.poll_drive(
                cx,
                reactor_timer.as_mut(),
                reactor_timer_armed,
                no_accept_or_timer_due,
            )
        })) {
            Ok(true) => more_ready = true,
            Ok(false) => {}
            Err(payload) => {
                let message = panic_payload_message(payload);
                caph_obs::trace::anomaly(
                    caph_obs::trace::Blame::Ours,
                    &format!("task crashed: h2_reactor w{worker_index}"),
                    &message,
                    None,
                );
                *reactor_timer_armed = None;
                if let Some(mut old) = h2_reactor.take()
                    && let Err(nested) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            old.shutdown_drain();
                            drop(old);
                        }))
                {
                    std::mem::forget(nested);
                }
                match build() {
                    Ok(fresh) => {
                        *h2_reactor = Some(fresh);
                        *reactor_rebuild_at = None;
                        more_ready = true;
                    }
                    Err(e) => {
                        caph_obs::warn!(
                            "worker {worker_index} H2 kTLS reactor rebuild failed: {e}"
                        );
                        let retry_at = tokio::time::Instant::now() + backoff;
                        *reactor_rebuild_at = Some(retry_at);
                        reactor_timer.as_mut().reset(retry_at);
                        *reactor_timer_armed = Some(retry_at);
                        if reactor_timer.as_mut().poll(cx).is_ready() {
                            *reactor_timer_armed = None;
                            more_ready = true;
                        }
                    }
                }
            }
        }
    }
    more_ready
}

async fn run_worker_accept_root_with_tick(
    worker_index: usize,
    mut cmd_rx: mpsc::UnboundedReceiver<WorkerCmd>,
    stopped: oneshot::Receiver<()>,
    balance: Arc<WorkerBalance>,
    mut handoff_rx: mpsc::Receiver<HandedOffConn>,
    tick: Duration,
) {
    let mut stopped = std::pin::pin!(stopped);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut accept_timer = AcceptTimer::new(None);
    let mut next_beat = tokio::time::Instant::now() + tick;
    let mut listeners: Vec<WorkerListener> = Vec::new();
    let self_slot = Arc::clone(balance.slot(worker_index));
    let mut tls_gate = TlsPendingGate::new(Arc::clone(self_slot.tls_admission()));
    let mut peer_tls_waiter: Option<crate::tls_admission::PeerTlsWaiter> = None;
    let mut rr_cursor = 0usize;
    let num_workers = balance.len();
    let mut probe_cursor = if num_workers <= 1 {
        1usize
    } else {
        (worker_index.wrapping_mul(17) % num_workers).max(1)
    };
    let mut cmd_open = true;
    let mut handoff_open = true;
    let mut reactor_rebuild_at: Option<tokio::time::Instant> = None;
    let mut h1_reactor = match crate::h1_reactor::PlainH1Reactor::new() {
        Ok(reactor) => Some(reactor),
        Err(e) => {
            caph_obs::warn!("worker {worker_index} plain H1 reactor creation failed: {e}");
            reactor_rebuild_at = Some(tokio::time::Instant::now() + REACTOR_REBUILD_BACKOFF);
            None
        }
    };
    let mut reactor_timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut reactor_timer_armed: Option<tokio::time::Instant> = None;
    let mut h2_reactor_rebuild_at: Option<tokio::time::Instant> = None;
    let mut h2_reactor = match crate::h2::reactor::H2KtlsReactor::new() {
        Ok(reactor) => Some(reactor),
        Err(e) => {
            caph_obs::warn!("worker {worker_index} H2 kTLS reactor creation failed: {e}");
            h2_reactor_rebuild_at = Some(tokio::time::Instant::now() + REACTOR_REBUILD_BACKOFF);
            None
        }
    };
    let mut h2_reactor_timer =
        std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
    let mut h2_reactor_timer_armed: Option<tokio::time::Instant> = None;

    std::future::poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            if let Some(reactor) = h1_reactor.as_mut() {
                reactor.shutdown_drain();
            }
            if let Some(reactor) = h2_reactor.as_mut() {
                reactor.shutdown_drain();
            }
            tls_gate.clear();
            peer_tls_waiter = None;
            handoff_rx.close();
            while handoff_rx.try_recv().is_ok() {}
            for entry in listeners.drain(..) {
                entry.stop_task();
            }
            return Poll::Ready(());
        }

        let was_empty = listeners.is_empty();
        if cmd_open {
            loop {
                match cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(WorkerCmd::AddListener { spec, ready })) => {
                        let port = spec.port;
                        register_worker_listener_with(
                            worker_index,
                            port,
                            ready,
                            &mut listeners,
                            || {
                                let entry = WorkerListener::new(worker_index, spec);
                                entry.beat.beat();
                                entry
                            },
                        );
                    }
                    Poll::Ready(Some(WorkerCmd::RemoveListener { id, done })) => {
                        if let Some(pos) = listeners.iter().position(|l| l.id == id) {
                            let removed = listeners.remove(pos);
                            removed.stop_task();
                        }
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                    }
                    Poll::Ready(None) => {
                        cmd_open = false;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        if was_empty && !listeners.is_empty() {
            next_beat = tokio::time::Instant::now() + tick;
        }

        // Remove any listener whose stop or shutdown signal resolved.
        let mut idx = 0;
        while idx < listeners.len() {
            if poll_listener_stop_or_shutdown(&mut listeners[idx], cx) {
                let removed = listeners.remove(idx);
                removed.stop_task();
            } else {
                idx += 1;
            }
        }

        // Handle persistent heartbeat / backoff timer expiry (including
        // deadlines that had already elapsed at the previous rearm).
        if listeners.is_empty() {
            accept_timer.clear();
        } else if let Some(fired_due) = accept_timer.poll_expired(timer.as_mut(), cx) {
            let now = tokio::time::Instant::now().max(fired_due);
            let beat_due = now >= next_beat;
            if beat_due {
                next_beat = now + tick;
            }
            for entry in &mut listeners {
                handle_worker_listener_tick(entry, now, beat_due);
            }
        }

        let has_local_tls = listeners.iter().any(|l| l.tls && l.paused_until.is_none());
        if !has_local_tls {
            tls_gate.clear();
            peer_tls_waiter = None;
        }

        let mut more_ready = false;
        let mut accepted_total = 0usize;
        let mut tls_accepted = 0usize;
        let mut handoff_more = false;
        let len = listeners.len();

        if handoff_open {
            let before_drain = accepted_total;
            let (phase1_limit, phase1_tls_limit) = phase1_handoff_limits(len, has_local_tls);
            handoff_more = drain_handoff_rx(
                cx,
                &mut handoff_rx,
                &mut handoff_open,
                tls_gate.admission(),
                &mut accepted_total,
                &mut tls_accepted,
                phase1_limit,
                phase1_tls_limit,
            );
            if accepted_total > before_drain {
                balance.notify_peer_tls_capacity();
            }
        }

        if len > 0 {
            let start = rr_cursor % len;
            let mut budget = AcceptTickBudget::new(accepted_total, tls_accepted);
            for offset in 0..len {
                if !budget.can_continue_tick() {
                    break;
                }
                let entry = &mut listeners[(start + offset) % len];
                if entry.paused_until.is_some() {
                    continue;
                }
                if !budget.can_poll_listener(entry.tls) {
                    continue;
                }
                enum AcceptedTlsPermit<'a> {
                    Plain,
                    Local(TlsPendingPermit),
                    Peer(PeerTlsReservation<'a>),
                }

                let mut accepted_entry = 0usize;
                let mut err_backoff = false;
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    while budget.can_poll_listener(entry.tls) {
                        let accepted_tls = if entry.tls {
                            match tls_gate.poll_reserve(cx) {
                                Poll::Ready(Some(permit)) => {
                                    peer_tls_waiter = None;
                                    AcceptedTlsPermit::Local(permit)
                                }
                                Poll::Ready(None) | Poll::Pending => {
                                    match balance.try_reserve_peer_tls_handoff(
                                        worker_index,
                                        &mut probe_cursor,
                                    ) {
                                        Some(peer_res) => {
                                            peer_tls_waiter = None;
                                            AcceptedTlsPermit::Peer(peer_res)
                                        }
                                        None => {
                                            // Register on `peer_tls_notify` with SeqCst waiter
                                            // count BEFORE rechecking peers so a concurrent
                                            // permit release or channel drain can never lose a
                                            // wakeup.
                                            match peer_tls_waiter.as_mut() {
                                                Some(waiter) => waiter.poll_arm(cx),
                                                None => {
                                                    peer_tls_waiter = Some(
                                                        balance
                                                            .peer_tls_notify()
                                                            .register_waiter(cx),
                                                    );
                                                }
                                            }
                                            match balance.try_reserve_peer_tls_handoff(
                                                worker_index,
                                                &mut probe_cursor,
                                            ) {
                                                Some(peer_res) => {
                                                    peer_tls_waiter = None;
                                                    AcceptedTlsPermit::Peer(peer_res)
                                                }
                                                None => {
                                                    budget.tls_saturated = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            AcceptedTlsPermit::Plain
                        };
                        match entry.listener.poll_accept(cx) {
                            Poll::Ready(Ok((stream, peer))) => {
                                let accepted_at = Instant::now();
                                if entry.runtime.generation != entry.shared.generation() {
                                    entry.runtime = entry.shared.current();
                                }
                                let global = &entry.runtime.config.global;
                                let caps = entry.shared.admission.caps(global);
                                let exempt = global.trusts(peer.ip());
                                if let Ok(admitted) =
                                    entry.shared.admission.admit(peer.ip(), caps, exempt)
                                {
                                    let tls_client_quota = entry
                                        .tls
                                        .then(|| {
                                            TlsClientQuota::from_per_client_limit(
                                                peer.ip(),
                                                caps.per_client,
                                                exempt,
                                            )
                                        })
                                        .flatten();
                                    match accepted_tls {
                                        AcceptedTlsPermit::Peer(mut peer_res) => {
                                            let target = balance.slot(peer_res.target_idx);
                                            let target_adm = target.tls_admission();
                                            if let Some(quota) = tls_client_quota
                                                && let Err(enforced_cap) = target_adm
                                                    .bind_pending_client(
                                                        &mut peer_res.tls_permit,
                                                        quota,
                                                    )
                                            {
                                                drop(peer_res);
                                                drop(stream);
                                                drop(admitted);
                                                target_adm.record_client_pending_refused(
                                                    quota.client,
                                                    enforced_cap,
                                                );
                                                accepted_entry += 1;
                                                budget.record_accepted(entry.tls);
                                                continue;
                                            }
                                            apply_accepted_socket_opts(
                                                &stream,
                                                &mut entry.nodelay,
                                                entry.user_timeout_inherited,
                                            );
                                            if let Ok(std_stream) = stream.into_std() {
                                                let conn = ConnGuard::with_worker(
                                                    Arc::clone(&entry.shared),
                                                    Some(target.acquire_conn()),
                                                );
                                                peer_res.send_permit.send(HandedOffConn {
                                                    shared: Arc::clone(&entry.shared),
                                                    stream: std_stream,
                                                    peer,
                                                    port: entry.port,
                                                    local_port: entry.local_port,
                                                    is_tls: true,
                                                    accepted_at,
                                                    admitted,
                                                    conn,
                                                    tls_permit: Some(peer_res.tls_permit),
                                                });
                                            } else {
                                                drop(peer_res);
                                                drop(admitted);
                                            }
                                        }
                                        AcceptedTlsPermit::Plain | AcceptedTlsPermit::Local(_) => {
                                            let pending_permit = match accepted_tls {
                                                AcceptedTlsPermit::Local(p) => Some(p),
                                                AcceptedTlsPermit::Plain
                                                | AcceptedTlsPermit::Peer(_) => None,
                                            };
                                            let conn = ConnGuard::new(Arc::clone(&entry.shared));
                                            match try_handoff_accepted(
                                                &balance,
                                                worker_index,
                                                &mut probe_cursor,
                                                &entry.shared,
                                                stream,
                                                peer,
                                                entry.port,
                                                entry.local_port,
                                                entry.tls,
                                                accepted_at,
                                                admitted,
                                                conn,
                                                pending_permit,
                                                tls_client_quota,
                                                &mut entry.nodelay,
                                                entry.user_timeout_inherited,
                                            ) {
                                                HandoffOutcome::HandedOff
                                                | HandoffOutcome::Dropped => {}
                                                HandoffOutcome::ServeLocal {
                                                    stream,
                                                    admitted,
                                                    mut conn,
                                                    local_tls_permit,
                                                } => {
                                                    let local_adm = tls_gate.admission();
                                                    let tls_ctx = match local_tls_permit {
                                                        Some(mut permit) => {
                                                            if let Some(quota) = tls_client_quota
                                                                && let Err(enforced_cap) = local_adm
                                                                    .bind_pending_client(
                                                                        &mut permit,
                                                                        quota,
                                                                    )
                                                            {
                                                                drop(permit);
                                                                drop(stream);
                                                                drop(conn);
                                                                drop(admitted);
                                                                local_adm
                                                                    .record_client_pending_refused(
                                                                        quota.client,
                                                                        enforced_cap,
                                                                    );
                                                                accepted_entry += 1;
                                                                budget.record_accepted(entry.tls);
                                                                continue;
                                                            }
                                                            Some((
                                                                Arc::clone(local_adm),
                                                                permit,
                                                                accepted_at,
                                                            ))
                                                        }
                                                        None => None,
                                                    };
                                                    apply_accepted_socket_opts(
                                                        &stream,
                                                        &mut entry.nodelay,
                                                        entry.user_timeout_inherited,
                                                    );
                                                    conn.attach_worker(self_slot.acquire_conn());
                                                    spawn_admitted(
                                                        &entry.shared,
                                                        stream,
                                                        peer,
                                                        entry.port,
                                                        entry.local_port,
                                                        admitted,
                                                        conn,
                                                        tls_ctx,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    drop(accepted_tls);
                                    drop(stream);
                                }
                                accepted_entry += 1;
                                budget.record_accepted(entry.tls);
                            }
                            Poll::Ready(Err(e)) => {
                                drop(accepted_tls);
                                if is_transient_accept_err(&e) {
                                    if !budget.record_transient_err(entry.tls) {
                                        break;
                                    }
                                    continue;
                                }
                                warn_accept_error(entry.port, &e);
                                err_backoff = true;
                                break;
                            }
                            Poll::Pending => {
                                drop(accepted_tls);
                                break;
                            }
                        }
                    }
                    if accepted_entry > 0 {
                        entry.beat.beat();
                    }
                }));
                if let Err(payload) = res {
                    entry.record_crash(payload);
                } else if err_backoff {
                    entry.crashed = false;
                    entry.paused_until = Some(tokio::time::Instant::now() + ACCEPT_ERR_BACKOFF);
                }
            }
            accepted_total = budget.accepted_total;
            tls_accepted = budget.tls_accepted;
            if !listeners.iter().any(|l| l.tls && l.paused_until.is_none()) {
                tls_gate.clear();
                peer_tls_waiter = None;
            }
            if budget.needs_repoll() {
                more_ready = true;
            }
            rr_cursor = (start + 1) % len;

            let due = listeners
                .iter()
                .filter_map(|l| l.paused_until)
                .fold(next_beat, tokio::time::Instant::min);
            if accept_timer.rearm(timer.as_mut(), due, cx) {
                more_ready = true;
            }
        } else {
            accept_timer.clear();
        }

        if handoff_open
            && handoff_more
            && accepted_total < ACCEPT_BATCH
            && tls_accepted < TLS_ACCEPT_QUANTUM
        {
            let before_drain = accepted_total;
            handoff_more = drain_handoff_rx(
                cx,
                &mut handoff_rx,
                &mut handoff_open,
                tls_gate.admission(),
                &mut accepted_total,
                &mut tls_accepted,
                ACCEPT_BATCH,
                TLS_ACCEPT_QUANTUM,
            );
            if accepted_total > before_drain {
                balance.notify_peer_tls_capacity();
            }
        }

        if handoff_more || accepted_total >= ACCEPT_BATCH {
            more_ready = true;
        }

        if drive_or_rebuild_h1_reactor(
            worker_index,
            &mut h1_reactor,
            &mut reactor_rebuild_at,
            reactor_timer.as_mut(),
            &mut reactor_timer_armed,
            cx,
            REACTOR_REBUILD_BACKOFF,
            crate::h1_reactor::PlainH1Reactor::new,
        ) {
            more_ready = true;
        }

        if drive_or_rebuild_h2_reactor(
            worker_index,
            &mut h2_reactor,
            &mut h2_reactor_rebuild_at,
            h2_reactor_timer.as_mut(),
            &mut h2_reactor_timer_armed,
            cx,
            REACTOR_REBUILD_BACKOFF,
            !more_ready,
            crate::h2::reactor::H2KtlsReactor::new,
        ) {
            more_ready = true;
        }

        if more_ready {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await;
}

/// Serves connections from an already bound listener until `stop` fires.
/// Public so tests and future socket activation can supply the listener.
pub async fn accept_loop(
    shared: Arc<Shared>,
    listener: TcpListener,
    port: u16,
    tls: bool,
    stop: watch::Receiver<bool>,
) {
    accept_on(
        shared,
        Arc::new(listener),
        port,
        tls,
        stop,
        Heartbeat::detached(),
    )
    .await;
}

/// The accept loop itself, on a shared listener so a supervised restart can
/// reuse the bound socket. Beats after each accept batch and every [`TICK`],
/// reusing one persistent pinned timer instead of allocating per accept.
pub async fn accept_on(
    shared: Arc<Shared>,
    listener: Arc<TcpListener>,
    port: u16,
    tls: bool,
    stop: watch::Receiver<bool>,
    beat: Heartbeat,
) {
    let tls_admission = tls.then(|| Arc::new(TlsAdmission::new()));
    accept_on_with_tls_admission(shared, listener, port, tls, stop, beat, tls_admission).await;
}

/// Fallback accept loop wired with shared per-runtime [`TlsAdmission`] when
/// running without worker threads (non-worker [`crate::listeners::Listeners`]
/// mode and tests).
pub(crate) async fn accept_on_with_tls_admission(
    shared: Arc<Shared>,
    listener: Arc<TcpListener>,
    port: u16,
    tls: bool,
    stop: watch::Receiver<bool>,
    beat: Heartbeat,
    tls_admission: Option<Arc<TlsAdmission>>,
) {
    accept_on_with_tick(shared, listener, port, tls, stop, beat, tls_admission, TICK).await;
}

#[allow(clippy::too_many_arguments)]
async fn accept_on_with_tick(
    shared: Arc<Shared>,
    listener: Arc<TcpListener>,
    port: u16,
    tls: bool,
    mut stop: watch::Receiver<bool>,
    beat: Heartbeat,
    tls_admission: Option<Arc<TlsAdmission>>,
    tick: Duration,
) {
    let (local_port, mut nodelay, user_timeout_inherited) =
        configure_listener_opts(&listener, port);
    let mut shutdown_signal = shared.shutdown_signal();
    let mut runtime = shared.current();
    let mut stop_fut = std::pin::pin!(until_set(&mut stop));
    let mut shutdown_fut = std::pin::pin!(until_set(&mut shutdown_signal));
    let mut next_beat = tokio::time::Instant::now() + tick;
    let mut timer = std::pin::pin!(tokio::time::sleep_until(next_beat));
    let mut accept_timer = AcceptTimer::new(Some(next_beat));
    let mut backoff_until: Option<tokio::time::Instant> = None;
    let mut tls_gate = tls.then(|| {
        TlsPendingGate::new(tls_admission.unwrap_or_else(|| Arc::new(TlsAdmission::new())))
    });
    let batch_limit = if tls {
        TLS_ACCEPT_QUANTUM
    } else {
        ACCEPT_BATCH
    };

    beat.beat();
    std::future::poll_fn(|cx| {
        if stop_fut.as_mut().poll(cx).is_ready() || shutdown_fut.as_mut().poll(cx).is_ready() {
            if let Some(gate) = tls_gate.as_mut() {
                gate.clear();
            }
            return Poll::Ready(());
        }

        if let Some(fired_due) = accept_timer.poll_expired(timer.as_mut(), cx) {
            let now = tokio::time::Instant::now().max(fired_due);
            if let Some(until) = backoff_until
                && now >= until
            {
                backoff_until = None;
            }
            if now >= next_beat {
                next_beat = now + tick;
                beat.beat();
            }
        }

        let mut more_ready = false;
        if backoff_until.is_none() {
            let mut accepted = 0usize;
            let mut transient_errs = 0usize;
            let mut tls_saturated = false;
            let mut transient_budget_hit = false;
            while accepted < batch_limit {
                let pending_permit = if let Some(gate) = tls_gate.as_mut() {
                    match gate.poll_reserve(cx) {
                        Poll::Ready(Some(permit)) => Some(permit),
                        Poll::Ready(None) | Poll::Pending => {
                            tls_saturated = true;
                            break;
                        }
                    }
                } else {
                    None
                };
                match listener.poll_accept(cx) {
                    Poll::Ready(Ok((stream, peer))) => {
                        let accepted_at = Instant::now();
                        let tls_ctx = match (tls_gate.as_ref(), pending_permit) {
                            (Some(gate), Some(permit)) => {
                                Some((Arc::clone(gate.admission()), permit, accepted_at))
                            }
                            _ => None,
                        };
                        admit_and_spawn_local(
                            &shared,
                            &mut runtime,
                            stream,
                            peer,
                            port,
                            local_port,
                            tls_ctx,
                            &mut nodelay,
                            user_timeout_inherited,
                        );
                        accepted += 1;
                    }
                    Poll::Ready(Err(e)) => {
                        drop(pending_permit);
                        if is_transient_accept_err(&e) {
                            transient_errs += 1;
                            if transient_errs >= batch_limit {
                                transient_budget_hit = true;
                                break;
                            }
                            continue;
                        }
                        warn_accept_error(port, &e);
                        backoff_until = Some(tokio::time::Instant::now() + ACCEPT_ERR_BACKOFF);
                        if let Some(gate) = tls_gate.as_mut() {
                            gate.clear();
                        }
                        break;
                    }
                    Poll::Pending => {
                        drop(pending_permit);
                        break;
                    }
                }
            }
            if accepted > 0 {
                beat.beat();
            }
            if (accepted >= batch_limit && !tls_saturated) || transient_budget_hit {
                more_ready = true;
            }
        } else if let Some(gate) = tls_gate.as_mut() {
            gate.clear();
        }

        let due = backoff_until.map_or(next_beat, |until| next_beat.min(until));
        if accept_timer.rearm(timer.as_mut(), due, cx) {
            more_ready = true;
        }
        if more_ready {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await;
}

/// What a parked socket brings back to a new active task.
pub(crate) struct Resumed {
    /// The idle deadline it was parked with.
    pub(crate) parked_until: Instant,
    /// Whether it holds a disarmed registration in the worker's idle epoll.
    pub(crate) cold: bool,
    /// Bytes the registry already read.
    pub(crate) buf: RecvBuf,
}

/// Compact active plain connection driver (`< 512 B` future, `< 4 KiB` hot
/// code).
///
/// Runs complete buffered HTTP/1.1 requests synchronously via
/// [`run_sync_h1_turn`] on worker-owned [`crate::h1_turn::TurnScratch`] (never
/// holding scratch references across `.await`), preserves Tokio's short-read
/// readiness clearing via `buf.read_from(&mut stream)` (zero extra `EAGAIN`),
/// promotes proven keep-alive connections into the worker's
/// [`crate::h1_reactor::PlainH1Reactor`], and funnels all cold paths through
/// one type-erased boxed future.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_plain(
    shared: Arc<Shared>,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    resumed: Option<Resumed>,
) {
    let (parked_until, cold, mut buf) = match resumed {
        Some(r) => (Some(r.parked_until), r.cold, r.buf),
        None => (None, false, RecvBuf::default()),
    };
    let mut guards = Some((admitted, conn));
    let mut active_conn = Some(crate::workers::ActiveConnGuard::enter());
    let mut runtime = shared.current();
    let mut last_host = FastHostCache::empty();
    let mut timing = PlainTiming::new(parked_until, runtime.config.global.timeouts.idle);
    let mut quiet_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut quiet_state = QuietState::new();

    let exit_fut: PlainColdFuture<'_> = loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;

        let from_buf = if !buf.is_empty() {
            true
        } else if timing.is_served() {
            let idle_at = timing.idle_at;
            let completion_now = timing.completed_at;
            let read_res = match timing.quiet_until() {
                Some(until) if should_retain_plain_burst_buf(&buf) => {
                    let res = quiet_before_lazy_opt(
                        until,
                        Some(completion_now),
                        &mut quiet_timer,
                        &mut quiet_state,
                        buf.read_from(&mut stream),
                    )
                    .await;
                    if !matches!(res, Ok(Ok(n)) if n > 0) {
                        buf.release();
                    }
                    res
                }
                Some(until) => {
                    buf.release();
                    Box::pin(read_plain_burst_released_cold(
                        &mut stream,
                        &mut buf,
                        until,
                        completion_now,
                        &mut quiet_timer,
                        &mut quiet_state,
                    ))
                    .await
                }
                None => Box::pin(read_plain_quiet_now_cold(&mut stream, &mut buf)).await,
            };
            match read_res {
                Ok(Ok(n)) if n > 0 => false,
                Ok(Ok(_)) | Ok(Err(_)) => {
                    drop(active_conn.take());
                    break Box::pin(close_plain_stream_only(stream));
                }
                Err(()) => {
                    if shared.is_shutting_down() {
                        drop(active_conn.take());
                        break Box::pin(serve_plain_slow_loop(
                            &shared,
                            stream,
                            peer,
                            port,
                            local_port,
                            buf,
                            Some(idle_at),
                            true,
                            timing.completed_opt(),
                            timing.rhythm_opt(),
                            Some((idle_at, None)),
                            LastFastHost::empty(),
                            false,
                            None,
                        ));
                    }
                    let warm = timing
                        .rhythm_opt()
                        .is_some_and(|gap| gap < crate::idle::WARM_FOR);
                    if idle_at > Instant::now() {
                        drop(active_conn.take());
                        if let Some((admitted, conn)) = guards.take() {
                            crate::idle::park(
                                stream,
                                shared,
                                peer,
                                port,
                                local_port,
                                admitted,
                                conn,
                                crate::idle::Park {
                                    deadline: idle_at,
                                    cold,
                                    warm,
                                },
                            );
                        }
                        return;
                    }
                    drop(active_conn.take());
                    break Box::pin(close_plain_stream_only(stream));
                }
            }
        } else {
            let got = Box::pin(read_first_plain_bytes_cold(
                &mut stream,
                &mut buf,
                &timeouts,
                timing.parked_until_opt(),
            ))
            .await;
            if !got {
                drop(active_conn.take());
                break Box::pin(close_plain_stream_only(stream));
            }
            false
        };

        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        let shutting_down = shared.is_shutting_down();
        match run_plain_sync_step(
            &shared,
            &runtime,
            &mut stream,
            &mut buf,
            peer,
            port,
            local_port,
            shutting_down,
            &mut last_host,
        ) {
            PlainSyncStep::Complete { keep_alive } => {
                if buf.is_empty() && !should_retain_plain_burst_buf(&buf) {
                    buf.release();
                }
                if !keep_alive {
                    drop(active_conn.take());
                    break Box::pin(close_plain_stream_only(stream));
                }
                timing.record_complete(buf.is_empty(), from_buf, &timeouts);
                if !shutting_down
                    && timing.served_reqs >= REACTOR_PROMOTE_AFTER_REQS
                    && (!buf.is_empty() || timing.has_quiet_window())
                    && crate::h1_reactor::has_active_reactor()
                    && let Some((admitted, conn)) = guards.take()
                {
                    drop(active_conn.take());
                    match try_promote_plain_cold(
                        stream, &shared, peer, port, local_port, admitted, conn, buf, last_host,
                        &timing, &timeouts, cold,
                    ) {
                        None => return,
                        Some(rejected) => {
                            let (s, b, h, a, c) = *rejected;
                            stream = s;
                            buf = b;
                            last_host = h;
                            guards = Some((a, c));
                            active_conn = Some(crate::workers::ActiveConnGuard::enter());
                        }
                    }
                }
            }
            PlainSyncStep::Close => {
                drop(active_conn.take());
                break Box::pin(close_plain_stream_only(stream));
            }
            PlainSyncStep::Escalate(outcome) => {
                drop(active_conn.take());
                break build_plain_cold_continuation(
                    &shared,
                    stream,
                    peer,
                    port,
                    local_port,
                    buf,
                    timing.parked_until_opt(),
                    timing.is_served(),
                    from_buf,
                    timing.completed_opt(),
                    timing.rhythm_opt(),
                    timing.idle_deadline_opt(),
                    *outcome,
                );
            }
        }
    };

    let (mut stream, park, aborted_slow) = exit_fut.await;
    if let Some((admitted, conn)) = guards.take() {
        if aborted_slow {
            abort_slow_plain(stream, conn, admitted);
            return;
        }
        if let Some((deadline, warm)) = park {
            crate::idle::park(
                stream,
                shared,
                peer,
                port,
                local_port,
                admitted,
                conn,
                crate::idle::Park {
                    deadline,
                    cold,
                    warm,
                },
            );
            return;
        }
        Box::pin(shutdown_plain_stream(&mut stream)).await;
        drop(conn);
        drop(admitted);
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn finish_plain_exit(
    shared: Arc<Shared>,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    cold: bool,
    park: Option<(Instant, bool)>,
    aborted_slow: bool,
) {
    if aborted_slow {
        abort_slow_plain(stream, conn, admitted);
        return;
    }
    if let Some((deadline, warm)) = park {
        crate::idle::park(
            stream,
            shared,
            peer,
            port,
            local_port,
            admitted,
            conn,
            crate::idle::Park {
                deadline,
                cold,
                warm,
            },
        );
        return;
    }
    shutdown_plain_stream(&mut stream).await;
    drop(conn);
    drop(admitted);
}

/// Prior keep alive timing state carried from a promoted `PlainH1Reactor` slot
/// into [`spawn_reactor_escalated_slow`] so served status, completion time,
/// rhythm, idle and quiet deadlines, and pipeline provenance stay intact.
#[derive(Clone, Copy)]
pub(crate) struct ReactorEscalatedTiming {
    pub(crate) idle_at: Instant,
    pub(crate) quiet_at: Instant,
    pub(crate) completed_at: Instant,
    pub(crate) rhythm: Option<Duration>,
    pub(crate) from_pipeline: bool,
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot that hit
/// `NeedOwnedInput` (partial head, incomplete body, reverse proxy, static miss,
/// WebSocket, `access_log`, `rateLimit`, `encode`, `400`/`413`, or shutdown).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_escalated_slow(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    timing: ReactorEscalatedTiming,
    cold: bool,
    buf: RecvBuf,
    skip_fast_once: bool,
) {
    tokio::spawn(async move {
        let (stream, park, aborted_slow) = Box::pin(serve_plain_slow_loop(
            &shared,
            stream,
            peer,
            port,
            local_port,
            buf,
            Some(timing.idle_at),
            true,
            Some(timing.completed_at),
            timing.rhythm,
            Some((timing.idle_at, Some(timing.quiet_at))),
            LastFastHost::empty(),
            skip_fast_once,
            Some(timing.from_pipeline),
        ))
        .await;
        finish_plain_exit(
            shared,
            stream,
            peer,
            port,
            local_port,
            admitted,
            conn,
            cold,
            park,
            aborted_slow,
        )
        .await;
    });
}

/// Prior keep-alive timing sample carried into cold response continuations so
/// inter-request rhythm and `quiet_window_for_load` survive async escalations.
#[derive(Clone, Copy, Default)]
pub(crate) struct ColdTiming {
    pub(crate) was_served: bool,
    pub(crate) from_buf: bool,
    pub(crate) prev_completed: Option<Instant>,
    pub(crate) prev_rhythm: Option<Duration>,
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot whose synchronous
/// non-blocking write returned partial or `WouldBlock`. Writes ONLY `suffix`
/// under `RateWatch` (crediting `already_sent` bytes) without re-running the
/// handler or retransmitting prefixes, then continues keep-alive if allowed.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_pending_write(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    suffix: Vec<u8>,
    already_sent: usize,
    keep_alive: bool,
    remaining_buf: RecvBuf,
    cold: bool,
    prior: ColdTiming,
) {
    tokio::spawn(async move {
        let (stream, park, aborted_slow) = Box::pin(finish_plain_pending_write_and_continue(
            &shared,
            stream,
            peer,
            port,
            local_port,
            remaining_buf,
            suffix,
            already_sent,
            keep_alive,
            prior,
        ))
        .await;
        finish_plain_exit(
            shared,
            stream,
            peer,
            port,
            local_port,
            admitted,
            conn,
            cold,
            park,
            aborted_slow,
        )
        .await;
    });
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot that produced a
/// large (`> 1 KiB`) module response, streaming `(head, body)` under `RateWatch`
/// without re-running the module.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_prepared_response(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    head: Vec<u8>,
    body: Vec<u8>,
    head_only: bool,
    keep_alive: bool,
    remaining_buf: RecvBuf,
    cold: bool,
    prior: ColdTiming,
) {
    tokio::spawn(async move {
        let (stream, park, aborted_slow) = Box::pin(finish_plain_prepared_response_and_continue(
            &shared,
            stream,
            peer,
            port,
            local_port,
            remaining_buf,
            head,
            body,
            head_only,
            keep_alive,
            prior,
        ))
        .await;
        finish_plain_exit(
            shared,
            stream,
            peer,
            port,
            local_port,
            admitted,
            conn,
            cold,
            park,
            aborted_slow,
        )
        .await;
    });
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot that hit a large
/// cached static file (`> 1 KiB`), streaming it vectored under `RateWatch`.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_fast_static(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    hit: files::FastStaticHit,
    head_only: bool,
    keep_alive: bool,
    remaining_buf: RecvBuf,
    cold: bool,
    prior: ColdTiming,
) {
    tokio::spawn(async move {
        let (stream, park, aborted_slow) = Box::pin(finish_plain_fast_static_and_continue(
            &shared,
            stream,
            peer,
            port,
            local_port,
            remaining_buf,
            hit,
            head_only,
            keep_alive,
            prior,
        ))
        .await;
        finish_plain_exit(
            shared,
            stream,
            peer,
            port,
            local_port,
            admitted,
            conn,
            cold,
            park,
            aborted_slow,
        )
        .await;
    });
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot whose module
/// panicked, emitting `500` with the matched generation's site headers without
/// re-running the module.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_module_panic(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    runtime: Arc<Runtime>,
    site_index: usize,
    head_only: bool,
    keep_alive: bool,
    remaining_buf: RecvBuf,
    cold: bool,
    prior: ColdTiming,
) {
    tokio::spawn(async move {
        let (stream, park, aborted_slow) = Box::pin(finish_plain_module_panic_and_continue(
            &shared,
            stream,
            peer,
            port,
            local_port,
            remaining_buf,
            runtime,
            site_index,
            head_only,
            keep_alive,
            prior,
        ))
        .await;
        finish_plain_exit(
            shared,
            stream,
            peer,
            port,
            local_port,
            admitted,
            conn,
            cold,
            park,
            aborted_slow,
        )
        .await;
    });
}

/// Spawns a Tokio continuation for a `PlainH1Reactor` slot that sent an invalid
/// HTTP/1.1 request head, answering `400`/`414`/`431` and closing.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reactor_protocol_error(
    _shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    err: caph_http::h1::HeadError,
) {
    tokio::spawn(async move {
        let (mut stream, aborted_slow) = Box::pin(finish_plain_protocol_error(
            stream, peer, port, local_port, err,
        ))
        .await;
        if aborted_slow {
            abort_slow_plain(stream, conn, admitted);
            return;
        }
        shutdown_plain_stream(&mut stream).await;
        drop(conn);
        drop(admitted);
    });
}

#[cold]
#[inline(never)]
fn abort_slow_plain(stream: tokio::net::TcpStream, conn: ConnGuard, admitted: Admitted) {
    // Confirmed slow-attack abort: send TCP RST and reclaim kernel socket
    // buffers immediately instead of waiting SHUTDOWN_TIMEOUT / FIN-WAIT-1.
    let _ = caph_sys::set_linger_abort(stream.as_raw_fd());
    drop(stream);
    drop(conn);
    drop(admitted);
}

#[cold]
#[inline(never)]
async fn shutdown_plain_stream(stream: &mut tokio::net::TcpStream) {
    // RFC 8446 section 6.1: bound close so a stalled peer cannot hold slots.
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, shutdown(stream)).await;
}

#[cold]
#[inline(never)]
async fn handle_head_timeout<S: Stream>(client: &mut Client<S>, limit: Duration) {
    if !reject_within(client, 408, limit).await {
        client.mark_aborted_slow();
    }
}

#[cold]
#[inline(never)]
async fn handle_invalid_head<S: Stream>(
    client: &mut Client<S>,
    e: caph_http::h1::HeadError,
    limit: Duration,
) {
    // Static reasons keep the signatures few and stable.
    caph_obs::trace::anomaly(
        caph_obs::trace::Blame::Peer,
        &format!("h1: rejected request ({e})"),
        &format!("from {}", client.info.remote),
        None,
    );
    let _ = reject_within(client, e.status, limit).await;
}

/// Outlined boxed wrapper around [`serve_request`] so the slow proxy/files
/// future is neither embedded in every active HTTP/1.1 connection task nor
/// inlined into the hot `serve_plain_active` / `serve_connection_with_shutdown`
/// machine code.
#[inline(never)]
async fn serve_request_boxed<D: Downstream>(
    shared: &Shared,
    runtime: &Runtime,
    client: &mut D,
) -> io::Result<Outcome> {
    Box::pin(serve_request(shared, runtime, client)).await
}

fn plain_burst_window() -> Duration {
    #[cfg(feature = "idle-profile")]
    {
        static WINDOW: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
        *WINDOW.get_or_init(|| {
            Duration::from_millis(
                std::env::var("CAPH_PROFILE_BURST_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
            )
        })
    }
    #[cfg(not(feature = "idle-profile"))]
    Duration::from_millis(10)
}

/// The slowest request rhythm that keeps a plain connection active under normal
/// load: a client back within a second is active, and parking it would cost
/// more CPU per request than the memory it frees for so short a time is worth.
const STEADY_GAP: Duration = Duration::from_secs(1);
/// Per-worker active non-parked connection count above which inter-request gaps
/// just past `STEADY_GAP` reflect worker scheduler sweep latency rather than
/// idle clients, so `quiet_window_for_load` tapers smoothly instead of snapping
/// to `Duration::ZERO` and thrashing `park_warm` / `idle::Registry::run`.
const CONGESTED_ACTIVE_CONNS: usize = 256;
/// Upper gap bound for the smooth congested taper (`STEADY_GAP..CONGESTED_MAX_GAP`,
/// linearly descending from `3s` at `1s` to `base` at `4s` before parking at
/// `>= 4s`).
const CONGESTED_MAX_GAP: Duration = Duration::from_secs(4);

/// How long a plain connection stays active after a response before parking
/// under low load (delegates to [`quiet_window_for_load`]).
#[cfg(test)]
fn quiet_window(gap: Option<Duration>) -> Duration {
    quiet_window_for_load(gap, 0)
}

/// How long a plain connection stays active after a response before parking.
/// A client that just paused `gap` between requests is likely to pause about
/// as long again, so a steady rhythm (a request every 17 ms, or 800 ms) stays
/// active for three times its pause instead of paying a park and a wake on
/// every request. Three, not two: the previous window's deadline stays armed
/// in the worker's driver until the next wait moves it, and at twice the pause
/// it would fall right when the next request is due, waking the worker for
/// nothing just before it.
///
/// Under low worker concurrency (`active_conns < CONGESTED_ACTIVE_CONNS`),
/// rhythms slower than [`STEADY_GAP`] park at once. Under high worker queue
/// depth (`active_conns >= CONGESTED_ACTIVE_CONNS`), the window tapers smoothly
/// from `3 * STEADY_GAP` at `1s` down to `base` at `CONGESTED_MAX_GAP` (`4s`)
/// before returning `Duration::ZERO`, preventing active connections whose
/// scheduler sweep briefly crosses `1.0s` from cliff-thrashing `park_warm`.
pub(crate) fn quiet_window_for_load(gap: Option<Duration>, active_conns: usize) -> Duration {
    let base = plain_burst_window();
    match gap {
        None => base,
        Some(gap) if gap <= STEADY_GAP => (gap * 3).max(base),
        Some(gap) if active_conns >= CONGESTED_ACTIVE_CONNS && gap < CONGESTED_MAX_GAP => {
            CONGESTED_MAX_GAP.saturating_sub(gap).max(base)
        }
        Some(_) => Duration::ZERO,
    }
}

/// Inline per-connection cache of the last validated fast-path `Host` header
/// for a given config generation, eliminating repeated authority port parsing,
/// host lowercasing, `hosts.lookup` hashing, and TLS SNI comparison across
/// keep-alive requests on the same connection.
struct LastFastHost {
    generation: u64,
    site_index: usize,
    len: u8,
    bytes: [u8; 64],
}

impl LastFastHost {
    #[inline]
    fn empty() -> Self {
        Self {
            generation: 0,
            site_index: 0,
            len: 0,
            bytes: [0; 64],
        }
    }

    #[inline]
    fn lookup(&self, generation: u64, raw_host: &[u8]) -> Option<usize> {
        if self.generation == generation
            && self.len as usize == raw_host.len()
            && &self.bytes[..self.len as usize] == raw_host
        {
            Some(self.site_index)
        } else {
            None
        }
    }

    #[inline]
    fn record(&mut self, generation: u64, raw_host: &[u8], site_index: usize) {
        if raw_host.len() <= self.bytes.len() {
            self.generation = generation;
            self.site_index = site_index;
            self.len = raw_host.len() as u8;
            self.bytes[..raw_host.len()].copy_from_slice(raw_host);
        }
    }
}

#[cold]
#[inline(never)]
async fn read_non_burst_plain_head(
    client: &mut Client<tokio::net::TcpStream>,
    timeouts: &ServerTimeouts,
    limits: &Limits,
    partial_buf: bool,
    parked_until: Option<Instant>,
) -> HeadRead {
    if partial_buf {
        client.read_head(timeouts, limits).await
    } else if let Some(at) = parked_until {
        // A resumed socket's idle clock started at its last response;
        // waking it (possibly for nothing) must not restart it.
        client.read_head_until(timeouts, limits, at).await
    } else {
        // Brand-new silent connection before its first request: bound the
        // wait by `read_header` (10s default) rather than `idle` (60s) so
        // silent Slowloris sockets release their task and slot promptly.
        let limit = timeouts.read_header.min(timeouts.idle);
        client
            .read_head_until(timeouts, limits, deadline_after(Instant::now(), limit))
            .await
    }
}

#[cold]
#[inline(never)]
async fn read_head_on_shutdown_drain(
    client: &mut Client<tokio::net::TcpStream>,
    timeouts: &ServerTimeouts,
    limits: &Limits,
    idle_at: Instant,
) -> HeadRead {
    client.leave_active();
    client.read_head_until(timeouts, limits, idle_at).await
}

/// Compact timing state for [`serve_plain`] (`48 B` vs `120 B` of nested
/// `Option<Instant>` / `Option<Duration>` fields).
#[derive(Clone, Copy)]
struct PlainTiming {
    idle_at: Instant,
    completed_at: Instant,
    quiet_window_ms: u32,
    rhythm_ms: u32,
    served_reqs: u32,
    has_completed: bool,
    has_parked_until: bool,
    has_idle_deadline: bool,
}

impl PlainTiming {
    fn new(parked_until: Option<Instant>, idle_timeout: Duration) -> Self {
        let now_fallback = Instant::now();
        let (idle_at, has_parked_until, completed_at, has_completed) = match parked_until {
            Some(at) => match at.checked_sub(idle_timeout) {
                Some(comp) => (at, true, comp, true),
                None => (at, true, now_fallback, false),
            },
            None => (now_fallback, false, now_fallback, false),
        };
        Self {
            idle_at,
            completed_at,
            quiet_window_ms: 0,
            rhythm_ms: u32::MAX,
            served_reqs: 0,
            has_completed,
            has_parked_until,
            has_idle_deadline: false,
        }
    }

    #[inline]
    fn is_served(&self) -> bool {
        self.served_reqs > 0
    }

    #[inline]
    fn parked_until_opt(&self) -> Option<Instant> {
        self.has_parked_until.then_some(self.idle_at)
    }

    #[inline]
    fn completed_opt(&self) -> Option<Instant> {
        self.has_completed.then_some(self.completed_at)
    }

    #[inline]
    fn rhythm_opt(&self) -> Option<Duration> {
        (self.rhythm_ms != u32::MAX).then(|| Duration::from_millis(u64::from(self.rhythm_ms)))
    }

    #[inline]
    fn has_quiet_window(&self) -> bool {
        self.has_idle_deadline && self.quiet_window_ms > 0
    }

    #[inline]
    fn quiet_until(&self) -> Option<Instant> {
        self.has_quiet_window().then(|| {
            deadline_after(
                self.completed_at,
                Duration::from_millis(u64::from(self.quiet_window_ms)),
            )
        })
    }

    #[inline]
    fn idle_deadline_opt(&self) -> Option<(Instant, Option<Instant>)> {
        self.has_idle_deadline
            .then(|| (self.idle_at, self.quiet_until()))
    }

    #[inline]
    fn record_complete(&mut self, buf_empty: bool, from_buf: bool, timeouts: &ServerTimeouts) {
        let prev_completed = self.completed_opt();
        let was_served = self.is_served();
        self.served_reqs = self.served_reqs.saturating_add(1);
        if buf_empty {
            let now = Instant::now();
            let gap = if from_buf && was_served {
                Some(Duration::ZERO)
            } else {
                prev_completed.map(|at| now.saturating_duration_since(at))
            };
            self.rhythm_ms = match gap {
                Some(d) => d.as_millis().min(u128::from(u32::MAX - 1)) as u32,
                None => u32::MAX,
            };
            self.completed_at = now;
            self.has_completed = true;
            let window = timeouts
                .idle
                .min(quiet_window_for_load(gap, crate::workers::active_conns()));
            self.idle_at = deadline_after(now, timeouts.idle);
            self.quiet_window_ms = window.as_millis().min(u128::from(u32::MAX)) as u32;
            self.has_idle_deadline = true;
        } else {
            if from_buf && was_served {
                self.rhythm_ms = 0;
            }
            self.quiet_window_ms = 0;
            self.has_idle_deadline = false;
        }
    }
}

/// Compact 16-byte result returned by [`run_plain_sync_step`] so
/// [`SyncTurnOutcome`] never lives inside [`serve_plain`]'s generator frame.
enum PlainSyncStep {
    Complete { keep_alive: bool },
    Close,
    Escalate(Box<SyncTurnOutcome>),
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_plain_sync_step(
    _shared: &Shared,
    runtime: &Arc<Runtime>,
    stream: &mut tokio::net::TcpStream,
    buf: &mut RecvBuf,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    shutting_down: bool,
    last_host: &mut FastHostCache,
) -> PlainSyncStep {
    let shed_keep_alive = crate::workers::should_shed_keep_alive();
    let outcome = with_turn_scratch(|scratch| {
        let ctx = SyncTurnCtx {
            runtime,
            limits: &Limits::default(),
            peer,
            port,
            local_port,
            shutting_down,
            shed_keep_alive,
            epoch_secs: None,
            now_instant: None,
        };
        let fd = stream.as_raw_fd();
        run_sync_h1_turn(buf.as_slice(), &mut scratch.work, &ctx, last_host, |wire| {
            caph_sys::send_nonblocking(fd, wire)
        })
    });
    match outcome {
        SyncTurnOutcome::Complete {
            consumed,
            keep_alive,
            ..
        } => {
            buf.consume(consumed);
            PlainSyncStep::Complete { keep_alive }
        }
        SyncTurnOutcome::WriteError => PlainSyncStep::Close,
        other => PlainSyncStep::Escalate(Box::new(other)),
    }
}

#[cold]
#[inline(never)]
async fn close_plain_stream_only(
    stream: tokio::net::TcpStream,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    (stream, None, false)
}

type RejectedPromote = Box<(
    tokio::net::TcpStream,
    RecvBuf,
    FastHostCache,
    Admitted,
    ConnGuard,
)>;

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn try_promote_plain_cold(
    stream: tokio::net::TcpStream,
    shared: &Arc<Shared>,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    leftover: RecvBuf,
    host: FastHostCache,
    timing: &PlainTiming,
    timeouts: &ServerTimeouts,
    cold: bool,
) -> Option<RejectedPromote> {
    let now = timing.completed_opt().unwrap_or_else(Instant::now);
    let (idle_at, quiet_at) = match timing.idle_deadline_opt() {
        Some((idle_at, Some(q_at))) => (idle_at, q_at),
        Some((idle_at, None)) => (idle_at, idle_at),
        None => (
            deadline_after(now, timeouts.idle),
            deadline_after(now, plain_burst_window().min(timeouts.idle)),
        ),
    };
    let candidate = crate::h1_reactor::PromoteCandidate {
        stream,
        shared: Arc::clone(shared),
        peer,
        port,
        local_port,
        admitted,
        conn,
        leftover,
        host,
        idle_deadline: idle_at,
        quiet_deadline: quiet_at,
        completed_at: now,
        rhythm: timing.rhythm_opt(),
        cold,
    };
    crate::h1_reactor::try_promote(candidate)
        .map(|c| Box::new((c.stream, c.leftover, c.host, c.admitted, c.conn)))
}

const PLAIN_BURST_BUF_RETAIN_MAX_ACTIVE: usize = 256;

#[inline]
fn should_retain_plain_burst_buf(buf: &RecvBuf) -> bool {
    if buf.capacity() > caph_http::buf::POOLED {
        return false;
    }
    #[cfg(feature = "idle-profile")]
    if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
        return false;
    }
    crate::workers::active_conns() <= PLAIN_BURST_BUF_RETAIN_MAX_ACTIVE
}

#[cold]
#[inline(never)]
async fn read_first_plain_bytes_cold(
    stream: &mut tokio::net::TcpStream,
    buf: &mut RecvBuf,
    timeouts: &ServerTimeouts,
    parked_until: Option<Instant>,
) -> bool {
    let wait = match parked_until {
        Some(at) => at.saturating_duration_since(Instant::now()),
        None => timeouts.read_header.min(timeouts.idle),
    };
    let deadline = deadline_after(Instant::now(), wait);
    let left = match tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        caph_http::io::read_ready(stream),
    )
    .await
    {
        Ok(Ok(())) => deadline.saturating_duration_since(Instant::now()),
        Ok(Err(_)) | Err(_) => return false,
    };
    match tokio::time::timeout(left, buf.read_from(stream)).await {
        Ok(Ok(n)) if n > 0 => true,
        _ => {
            buf.release();
            false
        }
    }
}

#[cold]
#[inline(never)]
async fn read_plain_burst_released_cold(
    stream: &mut tokio::net::TcpStream,
    buf: &mut RecvBuf,
    until: Instant,
    now: Instant,
    timer: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    state: &mut QuietState,
) -> Result<io::Result<usize>, ()> {
    match quiet_before_lazy_opt(
        until,
        Some(now),
        timer,
        state,
        caph_http::io::read_ready(stream),
    )
    .await
    {
        Ok(Ok(())) => {
            let res = quiet_before_lazy_opt(until, None, timer, state, buf.read_from(stream)).await;
            if !matches!(res, Ok(Ok(n)) if n > 0) {
                buf.release();
            }
            res
        }
        Ok(Err(e)) => Ok(Err(e)),
        Err(()) => Err(()),
    }
}

#[cold]
#[inline(never)]
async fn read_plain_quiet_now_cold(
    stream: &mut tokio::net::TcpStream,
    buf: &mut RecvBuf,
) -> Result<io::Result<usize>, ()> {
    buf.release();
    let ready = std::future::poll_fn(|cx| {
        Poll::Ready(match stream.poll_read_ready(cx) {
            Poll::Ready(res) => Some(res),
            Poll::Pending => None,
        })
    })
    .await;
    match ready {
        Some(Ok(())) => {
            let res = {
                let mut fut = std::pin::pin!(buf.read_from(stream));
                std::future::poll_fn(|cx| {
                    Poll::Ready(match fut.as_mut().poll(cx) {
                        Poll::Ready(v) => Some(v),
                        Poll::Pending => None,
                    })
                })
                .await
                .ok_or(())
            };
            if !matches!(res, Ok(Ok(n)) if n > 0) {
                buf.release();
            }
            res
        }
        Some(Err(e)) => Ok(Err(e)),
        None => Err(()),
    }
}

#[cold]
#[inline(never)]
async fn finish_plain_protocol_error(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    err: caph_http::h1::HeadError,
) -> (tokio::net::TcpStream, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    handle_invalid_head(&mut client, err, SHUTDOWN_TIMEOUT).await;
    let aborted = client.was_aborted_slow();
    (client.stream, aborted)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn continue_plain_after_cold_response(
    shared: &Shared,
    client: Client<tokio::net::TcpStream>,
    keep_alive: bool,
    prior: ColdTiming,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    if !keep_alive || client.was_aborted_slow() {
        let aborted = client.was_aborted_slow();
        return (client.stream, None, aborted);
    }
    let runtime = shared.current();
    let timeouts = runtime.config.global.timeouts;
    let now = Instant::now();
    let gap = if prior.from_buf && prior.was_served {
        Some(Duration::ZERO)
    } else {
        prior
            .prev_completed
            .map(|at| now.saturating_duration_since(at))
            .or(prior.prev_rhythm)
    };
    let (completed, rhythm, idle_deadline) = if client.buf.is_empty() {
        let window = timeouts
            .idle
            .min(quiet_window_for_load(gap, crate::workers::active_conns()));
        (
            Some(now),
            gap,
            Some((
                deadline_after(now, timeouts.idle),
                (!window.is_zero()).then(|| deadline_after(now, window)),
            )),
        )
    } else {
        (Some(now), gap, None)
    };
    serve_plain_slow_loop_with_client(
        shared,
        client,
        None,
        true,
        completed,
        rhythm,
        idle_deadline,
        LastFastHost::empty(),
        false,
        None,
    )
    .await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn finish_plain_pending_write_and_continue(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    buf: RecvBuf,
    suffix: Vec<u8>,
    already_sent: usize,
    keep_alive: bool,
    prior: ColdTiming,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    client.set_retain_burst_buf(true);
    client.enter_active();
    let runtime = shared.current();
    let timeouts = runtime.config.global.timeouts;
    client.configure_write_watch_for_generation(runtime.generation, &timeouts);
    if client
        .send_pending_suffix(&suffix, already_sent, keep_alive, timeouts.body_idle)
        .await
        .is_err()
    {
        let aborted = client.was_aborted_slow();
        return (client.stream, None, aborted);
    }
    continue_plain_after_cold_response(shared, client, keep_alive, prior).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn finish_plain_prepared_response_and_continue(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    buf: RecvBuf,
    head: Vec<u8>,
    body: Vec<u8>,
    head_only: bool,
    keep_alive: bool,
    prior: ColdTiming,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    client.set_retain_burst_buf(true);
    client.enter_active();
    let runtime = shared.current();
    let timeouts = runtime.config.global.timeouts;
    client.configure_write_watch_for_generation(runtime.generation, &timeouts);
    if client
        .send_static_head_and_body(
            &[&head],
            &body,
            head_only,
            keep_alive,
            timeouts.body_idle,
            files::h1_static_chunk_size(body.len()),
        )
        .await
        .is_err()
    {
        let aborted = client.was_aborted_slow();
        return (client.stream, None, aborted);
    }
    continue_plain_after_cold_response(shared, client, keep_alive, prior).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn finish_plain_fast_static_and_continue(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    buf: RecvBuf,
    hit: files::FastStaticHit,
    head_only: bool,
    keep_alive: bool,
    prior: ColdTiming,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    client.set_retain_burst_buf(true);
    client.enter_active();
    let runtime = shared.current();
    let timeouts = runtime.config.global.timeouts;
    client.configure_write_watch_for_generation(runtime.generation, &timeouts);
    if send_h1_fast_static(
        &mut client,
        &hit,
        &[],
        head_only,
        keep_alive,
        timeouts.body_idle,
    )
    .await
    .is_err()
    {
        let aborted = client.was_aborted_slow();
        return (client.stream, None, aborted);
    }
    continue_plain_after_cold_response(shared, client, keep_alive, prior).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn finish_plain_module_panic_and_continue(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    buf: RecvBuf,
    runtime: Arc<Runtime>,
    site_index: usize,
    head_only: bool,
    keep_alive: bool,
    prior: ColdTiming,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    client.set_retain_burst_buf(true);
    client.enter_active();
    if head_only {
        // RFC 9112 section 6.3: a HEAD response must never emit body bytes
        // while retaining Content-Length matching the GET error payload.
        let parsed = client.head.parse(
            b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            &Limits::default(),
        );
        debug_assert!(matches!(parsed, Ok(Some(_))));
    }
    let timeouts = runtime.config.global.timeouts;
    client.configure_write_watch_for_generation(runtime.generation, &timeouts);
    let site_headers = runtime
        .config
        .sites
        .get(site_index)
        .map_or(&[][..], |s| s.response_headers.as_slice());
    if send_fast_module_error(
        &mut client,
        500,
        site_headers,
        keep_alive,
        timeouts.body_idle,
    )
    .await
    .is_err()
    {
        let aborted = client.was_aborted_slow();
        return (client.stream, None, aborted);
    }
    if head_only {
        client.head.reset();
    }
    continue_plain_after_cold_response(shared, client, keep_alive, prior).await
}

type PlainColdFuture<'a> = Pin<
    Box<dyn Future<Output = (tokio::net::TcpStream, Option<(Instant, bool)>, bool)> + Send + 'a>,
>;

/// Synchronous cold factory mapping any non-fast [`SyncTurnOutcome`] onto a
/// single type-erased boxed future so `serve_plain` never embeds `Client`,
/// `SyncTurnOutcome`, `FastStaticHit`, `HeadError`, or multiple cold `.await`
/// generator states in its hot frame.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn build_plain_cold_continuation<'a>(
    shared: &'a Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    mut buf: RecvBuf,
    parked_until: Option<Instant>,
    served: bool,
    from_buf: bool,
    completed: Option<Instant>,
    rhythm: Option<Duration>,
    idle_deadline: Option<(Instant, Option<Instant>)>,
    outcome: SyncTurnOutcome,
) -> PlainColdFuture<'a> {
    let prior = ColdTiming {
        was_served: served,
        from_buf,
        prev_completed: completed,
        prev_rhythm: rhythm,
    };
    match outcome {
        SyncTurnOutcome::NeedOwnedInput | SyncTurnOutcome::NeedSlowRequest => {
            let skip_fast_once = matches!(outcome, SyncTurnOutcome::NeedSlowRequest);
            Box::pin(serve_plain_slow_loop(
                shared,
                stream,
                peer,
                port,
                local_port,
                buf,
                parked_until,
                served,
                completed,
                rhythm,
                idle_deadline,
                LastFastHost::empty(),
                skip_fast_once,
                Some(from_buf),
            ))
        }
        SyncTurnOutcome::PendingWrite {
            consumed,
            already_sent,
            suffix,
            keep_alive,
        } => {
            buf.consume(consumed);
            Box::pin(finish_plain_pending_write_and_continue(
                shared,
                stream,
                peer,
                port,
                local_port,
                buf,
                suffix,
                already_sent,
                keep_alive,
                prior,
            ))
        }
        SyncTurnOutcome::PreparedResponse {
            consumed,
            head,
            body,
            head_only,
            keep_alive,
        } => {
            buf.consume(consumed);
            Box::pin(finish_plain_prepared_response_and_continue(
                shared, stream, peer, port, local_port, buf, head, body, head_only, keep_alive,
                prior,
            ))
        }
        SyncTurnOutcome::FastStatic {
            consumed,
            hit,
            head_only,
            keep_alive,
        } => {
            buf.consume(consumed);
            Box::pin(finish_plain_fast_static_and_continue(
                shared, stream, peer, port, local_port, buf, hit, head_only, keep_alive, prior,
            ))
        }
        SyncTurnOutcome::ModulePanicked {
            consumed,
            runtime,
            site_index,
            head_only,
            keep_alive,
        } => {
            buf.consume(consumed);
            Box::pin(finish_plain_module_panic_and_continue(
                shared, stream, peer, port, local_port, buf, runtime, site_index, head_only,
                keep_alive, prior,
            ))
        }
        SyncTurnOutcome::ProtocolError(err) => Box::pin(async move {
            let (stream, aborted_slow) =
                finish_plain_protocol_error(stream, peer, port, local_port, err).await;
            (stream, None, aborted_slow)
        }),
        SyncTurnOutcome::Complete { .. } | SyncTurnOutcome::WriteError => {
            unreachable!("handled inline")
        }
    }
}

/// A deadline means an empty, quiet connection can park (warm when its last
/// pause was short enough to expect it back soon); otherwise close it.
#[cfg(test)]
async fn serve_plain_active(
    shared: &Shared,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    resumed: Option<Resumed>,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let (parked_until, mut buf) = match resumed {
        Some(r) => (Some(r.parked_until), r.buf),
        None => (None, RecvBuf::default()),
    };
    let mut active_conn = Some(crate::workers::ActiveConnGuard::enter());
    let mut runtime = shared.current();
    let mut last_host = FastHostCache::empty();
    let mut timing = PlainTiming::new(parked_until, runtime.config.global.timeouts.idle);
    let mut quiet_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut quiet_state = QuietState::new();

    let cold_fut: PlainColdFuture<'_> = loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;

        let from_buf = if !buf.is_empty() {
            true
        } else if timing.is_served() {
            let idle_at = timing.idle_at;
            let completion_now = timing.completed_at;
            let read_res = match timing.quiet_until() {
                Some(until) if should_retain_plain_burst_buf(&buf) => {
                    let res = quiet_before_lazy_opt(
                        until,
                        Some(completion_now),
                        &mut quiet_timer,
                        &mut quiet_state,
                        buf.read_from(&mut stream),
                    )
                    .await;
                    if !matches!(res, Ok(Ok(n)) if n > 0) {
                        buf.release();
                    }
                    res
                }
                Some(until) => {
                    buf.release();
                    Box::pin(read_plain_burst_released_cold(
                        &mut stream,
                        &mut buf,
                        until,
                        completion_now,
                        &mut quiet_timer,
                        &mut quiet_state,
                    ))
                    .await
                }
                None => Box::pin(read_plain_quiet_now_cold(&mut stream, &mut buf)).await,
            };
            match read_res {
                Ok(Ok(n)) if n > 0 => false,
                Ok(Ok(_)) | Ok(Err(_)) => return (stream, None, false),
                Err(()) => {
                    if shared.is_shutting_down() {
                        drop(active_conn.take());
                        break Box::pin(serve_plain_slow_loop(
                            shared,
                            stream,
                            peer,
                            port,
                            local_port,
                            buf,
                            Some(idle_at),
                            true,
                            timing.completed_opt(),
                            timing.rhythm_opt(),
                            Some((idle_at, None)),
                            LastFastHost::empty(),
                            false,
                            None,
                        ));
                    }
                    let warm = timing
                        .rhythm_opt()
                        .is_some_and(|gap| gap < crate::idle::WARM_FOR);
                    return (
                        stream,
                        (idle_at > Instant::now()).then_some((idle_at, warm)),
                        false,
                    );
                }
            }
        } else {
            let got = Box::pin(read_first_plain_bytes_cold(
                &mut stream,
                &mut buf,
                &timeouts,
                timing.parked_until_opt(),
            ))
            .await;
            if !got {
                return (stream, None, false);
            }
            false
        };

        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        let shutting_down = shared.is_shutting_down();
        match run_plain_sync_step(
            shared,
            &runtime,
            &mut stream,
            &mut buf,
            peer,
            port,
            local_port,
            shutting_down,
            &mut last_host,
        ) {
            PlainSyncStep::Complete { keep_alive } => {
                if buf.is_empty() && !should_retain_plain_burst_buf(&buf) {
                    buf.release();
                }
                if !keep_alive {
                    return (stream, None, false);
                }
                timing.record_complete(buf.is_empty(), from_buf, &timeouts);
            }
            PlainSyncStep::Close => return (stream, None, false),
            PlainSyncStep::Escalate(outcome) => {
                drop(active_conn.take());
                break build_plain_cold_continuation(
                    shared,
                    stream,
                    peer,
                    port,
                    local_port,
                    buf,
                    timing.parked_until_opt(),
                    timing.is_served(),
                    from_buf,
                    timing.completed_opt(),
                    timing.rhythm_opt(),
                    timing.idle_deadline_opt(),
                    *outcome,
                );
            }
        }
    };

    cold_fut.await
}

/// Full owned-`Client<TcpStream>` plain HTTP/1.1 continuation loop (outlined
/// cold so the hot `serve_plain_active_inner` future stays compact).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn serve_plain_slow_loop(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    buf: RecvBuf,
    parked_until: Option<Instant>,
    served: bool,
    completed: Option<Instant>,
    rhythm: Option<Duration>,
    idle_deadline: Option<(Instant, Option<Instant>)>,
    last_host: LastFastHost,
    skip_fast_once: bool,
    first_from_buf: Option<bool>,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let mut client = Client::new(
        stream,
        ConnInfo::new(peer, port, false, None).with_local_port(local_port),
    );
    client.buf = buf;
    client.set_retain_burst_buf(true);
    client.enter_active();
    serve_plain_slow_loop_with_client(
        shared,
        client,
        parked_until,
        served,
        completed,
        rhythm,
        idle_deadline,
        last_host,
        skip_fast_once,
        first_from_buf,
    )
    .await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn serve_plain_slow_loop_with_client(
    shared: &Shared,
    mut client: Client<tokio::net::TcpStream>,
    parked_until: Option<Instant>,
    mut served: bool,
    mut completed: Option<Instant>,
    mut rhythm: Option<Duration>,
    mut idle_deadline: Option<(Instant, Option<Instant>)>,
    mut last_host: LastFastHost,
    mut skip_fast_once: bool,
    mut first_from_buf: Option<bool>,
) -> (tokio::net::TcpStream, Option<(Instant, bool)>, bool) {
    let limits = Limits::default();
    let mut runtime = shared.current();
    let mut shutdown_rx = shared.shutdown_signal();
    let mut shutting_down = *shutdown_rx.borrow_and_update();
    if completed.is_none() {
        completed = parked_until.and_then(|at| at.checked_sub(runtime.config.global.timeouts.idle));
    }
    let mut quiet_timer = std::pin::pin!(tokio::time::sleep_until(
        parked_until.unwrap_or_else(Instant::now).into()
    ));
    let mut quiet_state = QuietState::new();
    let mut hoisted_scratch: Option<PooledModuleScratch> = None;
    const MAX_BATCH_REUSE: u8 = 16;
    let mut batch_count: u8 = 0;
    let mut static_now_stale = false;
    let park = loop {
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        let (head, from_buf) = if !client.buf.is_empty() {
            match client.try_buffered_head(&limits) {
                Some(head) => (head, first_from_buf.take().unwrap_or(true)),
                None => {
                    first_from_buf = None;
                    hoisted_scratch = None;
                    batch_count = 0;
                    static_now_stale = false;
                    (
                        read_non_burst_plain_head(&mut client, &timeouts, &limits, true, None)
                            .await,
                        false,
                    )
                }
            }
        } else if served {
            first_from_buf = None;
            hoisted_scratch = None;
            batch_count = 0;
            static_now_stale = false;
            let (_, quiet) =
                idle_deadline.expect("a served keep-alive response has an idle deadline");
            let completion_now =
                completed.expect("a served keep-alive response records completion time");
            let quiet = match quiet {
                Some(until) => Quiet::Burst {
                    until,
                    now: completion_now,
                    timer: quiet_timer.as_mut(),
                    state: &mut quiet_state,
                },
                None => Quiet::Now,
            };
            (
                client.read_head_park(&timeouts, &limits, quiet).await,
                false,
            )
        } else {
            first_from_buf = None;
            hoisted_scratch = None;
            batch_count = 0;
            static_now_stale = false;
            (
                read_non_burst_plain_head(&mut client, &timeouts, &limits, false, parked_until)
                    .await,
                false,
            )
        };
        let head = if matches!(head, HeadRead::Park) && shared.is_shutting_down() {
            let (idle_at, _) = idle_deadline.expect("a quiet wait follows a keep-alive response");
            Box::pin(read_head_on_shutdown_drain(
                &mut client,
                &timeouts,
                &limits,
                idle_at,
            ))
            .await
        } else {
            head
        };
        match head {
            HeadRead::Ready => {}
            HeadRead::Park => {
                hoisted_scratch = None;
                let warm = rhythm.is_some_and(|gap| gap < crate::idle::WARM_FOR);
                break idle_deadline
                    .map(|(idle, _)| (idle, warm))
                    .filter(|(at, _)| *at > Instant::now());
            }
            HeadRead::Closed => break None,
            HeadRead::Timeout => {
                hoisted_scratch = None;
                client.leave_active();
                Box::pin(handle_head_timeout(&mut client, SHUTDOWN_TIMEOUT)).await;
                break None;
            }
            HeadRead::Invalid(e) => {
                hoisted_scratch = None;
                client.leave_active();
                Box::pin(handle_invalid_head(&mut client, e, SHUTDOWN_TIMEOUT)).await;
                break None;
            }
        }
        client.enter_active();
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        client.configure_write_watch_for_generation(runtime.generation, &timeouts);
        if !shutting_down && shutdown_rx.has_changed().unwrap_or(true) {
            shutting_down = *shutdown_rx.borrow_and_update();
        }
        let shed_keep_alive = crate::workers::should_shed_keep_alive();
        let prev_completed = completed;
        let was_served = served;
        let mut req_now: Option<Instant> = match prev_completed {
            Some(ts)
                if from_buf
                    && !static_now_stale
                    && batch_count > 0
                    && batch_count < MAX_BATCH_REUSE =>
            {
                batch_count += 1;
                Some(ts)
            }
            _ => {
                batch_count = 0;
                None
            }
        };
        let fast = if std::mem::take(&mut skip_fast_once) {
            None
        } else {
            try_h1_fast(
                shutting_down,
                shed_keep_alive,
                &runtime,
                &client,
                &mut last_host,
                &mut req_now,
            )
        };
        let (keep_alive, req_started) = match fast {
            Some(H1FastDispatch::Module(fast_mod)) => {
                match serve_h1_fast_module_with_scratch(
                    &mut client,
                    fast_mod,
                    &[],
                    &timeouts,
                    &mut hoisted_scratch,
                )
                .await
                {
                    Ok((keep_alive, async_started)) => {
                        static_now_stale = true;
                        if async_started.is_some() || client.last_write_yielded() {
                            batch_count = 0;
                        }
                        (keep_alive, async_started)
                    }
                    Err(_) => break None,
                }
            }
            Some(H1FastDispatch::Static {
                hit,
                head_only,
                keep_alive,
            }) => {
                hoisted_scratch = None;
                if static_now_stale || batch_count == 0 {
                    batch_count = 1;
                    static_now_stale = false;
                    completed = req_now;
                }
                let Ok(bytes_out) = send_h1_fast_static(
                    &mut client,
                    &hit,
                    &[],
                    head_only,
                    keep_alive,
                    timeouts.body_idle,
                )
                .await
                else {
                    break None;
                };
                if bytes_out > 0 || client.last_write_yielded() {
                    batch_count = 0;
                    static_now_stale = true;
                }
                (keep_alive, req_now)
            }
            Some(H1FastDispatch::ModulePanicked { site_headers }) => {
                hoisted_scratch = None;
                let _ = send_fast_module_error(
                    &mut client,
                    500,
                    site_headers,
                    false,
                    timeouts.body_idle,
                )
                .await;
                break None;
            }
            None => {
                hoisted_scratch = None;
                batch_count = 0;
                static_now_stale = false;
                let started = req_now.unwrap_or_else(Instant::now);
                let outcome = match serve_request_boxed(shared, &runtime, &mut client).await {
                    Ok(outcome) => outcome,
                    Err(_) => break None,
                };
                log_access(&client, &runtime, &outcome, started);
                (outcome.keep_alive, Some(started))
            }
        };
        served = true;
        if !keep_alive || client.was_aborted_slow() {
            break None;
        }
        if client.buf.is_empty() {
            hoisted_scratch = None;
            batch_count = 0;
            static_now_stale = false;
            let now = Instant::now();
            let gap = if from_buf && was_served {
                Some(Duration::ZERO)
            } else {
                let sample = req_started.unwrap_or(now);
                prev_completed.map(|at| sample.saturating_duration_since(at))
            };
            rhythm = gap;
            completed = Some(now);
            let window = timeouts
                .idle
                .min(quiet_window_for_load(gap, crate::workers::active_conns()));
            idle_deadline = Some((
                deadline_after(now, timeouts.idle),
                (!window.is_zero()).then(|| deadline_after(now, window)),
            ));
        } else {
            if from_buf && was_served {
                rhythm = Some(Duration::ZERO);
            } else if let Some(sample) = req_started {
                rhythm = prev_completed.map(|at| sample.saturating_duration_since(at));
                completed = Some(sample);
            }
            idle_deadline = None;
        }
    };
    drop(hoisted_scratch);
    let aborted_slow = client.was_aborted_slow();
    (client.stream, park, aborted_slow)
}

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_RECORD_TYPE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const MAX_STAGE1_CLIENT_HELLO_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage1Need {
    /// Complete `ClientHello` record(s) received (or non-`0x16` / malformed
    /// record header ready for immediate `rustls` fast fail, or Stage 1 16 KiB
    /// buffer cap reached).
    Ready,
    /// More bytes are still required before entering Stage 2.
    More,
}

/// Inspects Stage 1 `prefix` to decide whether a complete TLS `ClientHello`
/// handshake message (or a non-handshake fast fail prefix) has arrived.
///
/// Tracks handshake message length across TLS `0x16` record boundaries (capped
/// at 16 KiB) so 1-byte stalls, 5-byte partial headers, and 1-byte fragmented
/// TLS records all stay in Stage 1 without consuming Stage 2 `TLS_HANDSHAKE_MAX`.
fn stage1_client_hello_status(prefix: &[u8]) -> Stage1Need {
    if prefix.is_empty() {
        return Stage1Need::More;
    }
    if prefix[0] != TLS_HANDSHAKE_RECORD_TYPE || prefix.len() >= MAX_STAGE1_CLIENT_HELLO_BYTES {
        return Stage1Need::Ready;
    }
    let mut offset = 0usize;
    let mut handshake_bytes = 0usize;
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_len = 0usize;
    let mut client_hello_total: Option<usize> = None;

    while offset < prefix.len() {
        if prefix[offset] != TLS_HANDSHAKE_RECORD_TYPE {
            return Stage1Need::Ready;
        }
        let header_end = offset + TLS_RECORD_HEADER_LEN;
        if prefix.len() < header_end {
            return Stage1Need::More;
        }
        let record_len = u16::from_be_bytes([prefix[offset + 3], prefix[offset + 4]]) as usize;
        if record_len == 0 {
            return Stage1Need::Ready;
        }
        let record_end = header_end.saturating_add(record_len);
        if record_end > MAX_STAGE1_CLIENT_HELLO_BYTES {
            return Stage1Need::More;
        }
        if prefix.len() < record_end {
            return Stage1Need::More;
        }
        let payload = &prefix[header_end..record_end];
        if hs_hdr_len < 4 {
            let take = (4 - hs_hdr_len).min(payload.len());
            hs_hdr[hs_hdr_len..hs_hdr_len + take].copy_from_slice(&payload[..take]);
            hs_hdr_len += take;
            if hs_hdr_len == 4 {
                if hs_hdr[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                    return Stage1Need::Ready;
                }
                let msg_len = ((hs_hdr[1] as usize) << 16)
                    | ((hs_hdr[2] as usize) << 8)
                    | (hs_hdr[3] as usize);
                client_hello_total = Some(4usize.saturating_add(msg_len));
            }
        }
        handshake_bytes = handshake_bytes.saturating_add(record_len);
        offset = record_end;
        if let Some(total) = client_hello_total
            && handshake_bytes >= total
        {
            return Stage1Need::Ready;
        }
    }
    Stage1Need::More
}

/// Consuming Stage 1 `ClientHello` reader with zero `MSG_PEEK` spinning, zero
/// heap allocation while silent, and no stack buffer held across `.await`.
async fn read_stage1_client_hello(stream: &tokio::net::TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = Vec::new();
    loop {
        stream.readable().await?;
        let mut scratch = [0u8; 2048];
        loop {
            let remaining = MAX_STAGE1_CLIENT_HELLO_BYTES.saturating_sub(prefix.len());
            if remaining == 0 {
                return Ok(Some(prefix));
            }
            let cap = remaining.min(scratch.len());
            match stream.try_read(&mut scratch[..cap]) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    prefix.extend_from_slice(&scratch[..n]);
                    if stage1_client_hello_status(&prefix) == Stage1Need::Ready {
                        return Ok(Some(prefix));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
    }
}

/// Runs the two-stage admitted TLS handshake under one absolute `read_header`
/// deadline measured from `accepted_at`:
///
/// 1. Holds ONLY `pending_permit` while reading the complete `ClientHello`
///    record(s) (or a non-`0x16` fast-fail prefix) via real consuming socket
///    reads (silent and 1-byte stalled sockets never acquire an active
///    handshake permit or allocate `rustls::ServerConnection`).
/// 2. Acquires per-client and worker-wide active handshake permits from
///    `tls_admission` under the remaining absolute `read_header` deadline.
/// 3. Only after acquiring the active permit, constructs and boxes
///    `caph_tls::accept_tcp_with_prefix(...)` and races it against the same
///    deadline.
///
/// Both TLS admission permits drop before this function returns, strictly
/// before ALPN dispatch to HTTP/2 or HTTP/1.1.
pub(crate) async fn admit_and_handshake(
    shared: &Shared,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    tls_admission: Arc<TlsAdmission>,
    pending_permit: TlsPendingPermit,
    accepted_at: Instant,
) -> Option<caph_tls::ServerTcpTls> {
    let _pending_permit = pending_permit;
    let limit = shared.current().config.global.timeouts.read_header;
    let deadline = deadline_after(accepted_at, limit);
    let fd = stream.as_raw_fd();

    let now = Instant::now();
    if now >= deadline {
        record_tls_handshake_timeout(fd, peer);
        drop(stream);
        return None;
    }

    // Under local Stage 1 pending pressure (`in_flight_pending >= pending_limit / 2`),
    // enforce the tightened `TLS_PRESSURE_CLIENT_HELLO_TIMEOUT` (2s) deadline
    // across the ENTIRE Stage 1 ClientHello read so 1-byte / partial-header
    // stalls clear promptly. Calm workers extend to the full `deadline` at the
    // 2s checkpoint; sockets completing a ClientHello restore the remaining
    // `deadline` for Stages 2 and 3.
    let entered_under_pressure = tls_admission.check_and_record_pressure();
    let mut stage1_deadline = deadline.min(deadline_after(now, TLS_PRESSURE_CLIENT_HELLO_TIMEOUT));
    let mut timer = std::pin::pin!(tokio::time::sleep_until(stage1_deadline.into()));

    // Stage 1: consume complete ClientHello record(s) (or non-0x16 prefix)
    // before acquiring Stage 2 handshake permits or constructing rustls state.
    let prefix = {
        let mut read_fut = std::pin::pin!(read_stage1_client_hello(&stream));
        loop {
            match race(&mut read_fut, &mut timer).await {
                Either::Left(Ok(Some(prefix))) => break Some(prefix),
                Either::Left(Ok(None)) => {
                    let eof = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed during TLS handshake",
                    );
                    record_tls_handshake_error(peer, &eof);
                    break None;
                }
                Either::Left(Err(e)) => {
                    record_tls_handshake_error(peer, &e);
                    break None;
                }
                Either::Right(()) => {
                    if stage1_deadline >= deadline
                        || entered_under_pressure
                        || tls_admission
                            .under_pending_pressure_recently(TLS_PRESSURE_CLIENT_HELLO_TIMEOUT)
                    {
                        record_tls_handshake_timeout(fd, peer);
                        break None;
                    }
                    stage1_deadline = deadline;
                    timer.as_mut().reset(deadline.into());
                }
            }
        }
    };
    let Some(prefix) = prefix else {
        drop(stream);
        return None;
    };

    if Instant::now() >= deadline {
        record_tls_handshake_timeout(fd, peer);
        drop(stream);
        return None;
    }

    if stage1_deadline < deadline {
        timer.as_mut().reset(deadline.into());
    }

    // Stage 2a: enforce per-client active handshake quota (when enabled)
    // before acquiring or queueing on the worker-wide handshake semaphore so
    // one abusive client cannot monopolize active handshakes or FIFO waiters,
    // while legitimate parallel bursts pace smoothly under `read_header`.
    let _client_handshake_guard = match _pending_permit.client_handshake_quota() {
        Some((client, handshake_max)) => {
            match tls_admission.try_acquire_client_handshake(client, handshake_max) {
                Some(guard) => Some(guard),
                None => match race(
                    tls_admission.acquire_client_handshake(client, handshake_max),
                    &mut timer,
                )
                .await
                {
                    Either::Left(Some(guard)) => Some(guard),
                    Either::Left(None) => return None,
                    Either::Right(()) => {
                        tls_admission.record_client_handshake_refused(client, handshake_max);
                        record_tls_handshake_timeout(fd, peer);
                        drop(stream);
                        return None;
                    }
                },
            }
        }
        None => None,
    };

    // Stage 2b: acquire a worker-wide active handshake permit under the same
    // absolute deadline.
    let _handshake_permit = match tls_admission.try_acquire_handshake() {
        Some(permit) => permit,
        None => match race(tls_admission.acquire_handshake(), &mut timer).await {
            Either::Left(Some(permit)) => permit,
            Either::Left(None) => return None,
            Either::Right(()) => {
                record_tls_handshake_timeout(fd, peer);
                drop(stream);
                return None;
            }
        },
    };

    if Instant::now() >= deadline {
        record_tls_handshake_timeout(fd, peer);
        drop(stream);
        return None;
    }

    // Stage 3: ONLY after acquiring `_handshake_permit`, construct and box
    // `caph_tls::accept_tcp_with_prefix(...)` so pending tasks never reserve
    // `ServerConnection` stack/frame space.
    //
    // Cancel safety: `accept_fut` remains alive in this binding while `timer`
    // fires, so `fd` is still owned by `stream` inside `accept_fut` when
    // `record_tls_handshake_timeout` sets `SO_LINGER(1, 0)` right before
    // `accept_fut` drops.
    let mut accept_fut = Box::pin(caph_tls::accept_tcp_with_prefix(
        stream,
        &prefix,
        shared.tls_for_port(port),
    ));
    match race(&mut accept_fut, &mut timer).await {
        Either::Left(Ok(tls)) => Some(tls),
        // Counted by kind (a client rejecting our certificate shows up as
        // its alert); each is the client's doing, so logged at info.
        Either::Left(Err(e)) => {
            record_tls_handshake_error(peer, &e);
            None
        }
        Either::Right(()) => {
            record_tls_handshake_timeout(fd, peer);
            drop(accept_fut);
            None
        }
    }
}

/// Outgoing TLS ciphertext buffer limit for established HTTP/1.1 buffered
/// `ServerTls<TcpStream>` connections (bounded for slow read memory safety
/// while letting responses up to 80 KiB flush in a single vectored write).
const H1_TLS_BUFFER_LIMIT: usize = 96 * 1024;

/// Completes the two-stage admitted TLS handshake (bounded by a single
/// absolute `read_header` deadline from accept) and then serves HTTP over it.
#[allow(clippy::too_many_arguments)]
async fn handshake_then_serve(
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    tls_admission: Arc<TlsAdmission>,
    pending_permit: TlsPendingPermit,
    accepted_at: Instant,
) {
    // Both TLS admission permits (and the `Arc<TlsAdmission>` handle) drop as
    // `admit_and_handshake` returns, strictly before ALPN dispatch to H2/H1.
    let Some(tls) = admit_and_handshake(
        &shared,
        stream,
        peer,
        port,
        tls_admission,
        pending_permit,
        accepted_at,
    )
    .await
    else {
        return;
    };
    let sni = tls.server_name().map(str::to_owned);
    let leaf_cert_der = shared.certs_for_port(port).leaf_der(sni.as_deref());
    // RFC 9113 section 3.2: HTTP/2 over TLS is chosen by ALPN "h2".
    // Box each post-handshake protocol driver so TLS HTTP/1.1 tasks do
    // not reserve space for the HTTP/2 driver and `accept_on` avoids
    // copying a combined ~11.7 KiB future on stack per accept.
    if tls.alpn_protocol() == Some(b"h2") {
        let mut info = ConnInfo::new(peer, port, true, sni)
            .with_local_port(local_port)
            .with_leaf_cert_der(leaf_cert_der);
        info.alt_svc = shared.alt_svc(port);
        if let Some((tls, info, _admitted, conn)) =
            crate::h2::reactor::try_enroll(Arc::clone(&shared), tls, info, admitted, conn)
        {
            Box::pin(crate::h2::serve(shared, tls, info, conn)).await;
        }
    } else {
        let _admitted = admitted;
        match tls.into_buffered() {
            Ok(mut buffered) => {
                buffered.set_buffer_limit(Some(H1_TLS_BUFFER_LIMIT));
                Box::pin(serve_connection_with_shutdown::<
                    caph_tls::ServerTls<tokio::net::TcpStream>,
                >(
                    shared,
                    buffered,
                    peer,
                    port,
                    local_port,
                    true,
                    sni,
                    leaf_cert_der,
                    conn,
                    SHUTDOWN_TIMEOUT,
                ))
                .await;
            }
            Err(other) => {
                Box::pin(serve_connection_with_shutdown::<caph_tls::ServerTcpTls>(
                    shared,
                    other,
                    peer,
                    port,
                    local_port,
                    true,
                    sni,
                    leaf_cert_der,
                    conn,
                    SHUTDOWN_TIMEOUT,
                ))
                .await;
            }
        }
    }
}

#[cold]
#[inline(never)]
fn record_tls_handshake_error(peer: SocketAddr, e: &io::Error) {
    caph_obs::trace::anomaly(
        caph_obs::trace::Blame::Peer,
        &caph_tls::stream::handshake_failure(e),
        &format!("from {peer}: {e}"),
        None,
    );
}

#[cold]
#[inline(never)]
fn record_tls_handshake_timeout(fd: std::os::fd::RawFd, peer: SocketAddr) {
    // Confirmed slow TLS handshake abort: send RST on close to avoid
    // FIN-WAIT-1 orphan buildup while `stream` is still alive inside
    // `accept_fut`.
    let _ = caph_sys::set_linger_abort(fd);
    caph_obs::trace::anomaly(
        caph_obs::trace::Blame::Peer,
        "tls handshake: timed out",
        &format!("from {peer}"),
        None,
    );
}

/// Resolves once the flag is true, or when its sender drops. Unlike
/// `watch::Receiver::wait_for` it holds no lock guard across an await, so the
/// caller's future stays `Send`.
async fn until_set(flag: &mut watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            return;
        }
    }
}

/// Serves one client connection until it closes. `tls` says whether the
/// stream is TLS, stated rather than inferred from `sni`, since a TLS
/// client may send no SNI.
pub async fn serve_connection<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    tls: bool,
    sni: Option<String>,
) {
    let conn = ConnGuard::new(Arc::clone(&shared));
    serve_connection_guarded(shared, stream, peer, port, tls, sni, conn).await;
}

async fn serve_connection_guarded<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    tls: bool,
    sni: Option<String>,
    conn: ConnGuard,
) {
    let local_port = stream
        .as_tcp()
        .and_then(|t| t.local_addr().ok())
        .map_or(port, |a| a.port());
    let leaf_cert_der = tls
        .then(|| shared.certs_for_port(port).leaf_der(sni.as_deref()))
        .flatten();
    serve_connection_with_shutdown(
        shared,
        stream,
        peer,
        port,
        local_port,
        tls,
        sni,
        leaf_cert_der,
        conn,
        SHUTDOWN_TIMEOUT,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection_with_shutdown<S: Stream>(
    shared: Arc<Shared>,
    stream: S,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    tls: bool,
    sni: Option<String>,
    leaf_cert_der: Option<Arc<[u8]>>,
    _conn: ConnGuard,
    shutdown_limit: Duration,
) {
    let mut info = ConnInfo::new(peer, port, tls, sni)
        .with_local_port(local_port)
        .with_leaf_cert_der(leaf_cert_der);
    if tls {
        info.alt_svc = shared.alt_svc(port);
    }
    let alt_svc_h1: Box<[u8]> = info
        .alt_svc
        .as_deref()
        .map(|value| {
            let mut line = Vec::with_capacity(b"Alt-Svc: ".len() + value.len() + 2);
            caph_http::h1::write::header(&mut line, b"Alt-Svc", value.as_bytes());
            line.into_boxed_slice()
        })
        .unwrap_or_default();
    let mut client = Client::new(stream, info);
    let mut runtime = shared.current();
    let mut shutdown_rx = shared.shutdown_signal();
    let mut shutting_down = *shutdown_rx.borrow_and_update();
    let limits = Limits::default();
    let mut served = false;
    let mut last_host = LastFastHost::empty();
    let mut hoisted_scratch: Option<PooledModuleScratch> = None;
    const MAX_BATCH_REUSE: u8 = 16;
    let mut batch_now: Option<Instant> = None;
    let mut batch_count: u8 = 0;
    loop {
        let head = if !client.buf.is_empty() {
            match client.try_buffered_head(&limits) {
                Some(head) => head,
                None => {
                    hoisted_scratch = None;
                    batch_now = None;
                    batch_count = 0;
                    if runtime.generation != shared.generation() {
                        runtime = shared.current();
                    }
                    let timeouts = runtime.config.global.timeouts;
                    client.read_head(&timeouts, &limits).await
                }
            }
        } else {
            hoisted_scratch = None;
            batch_now = None;
            batch_count = 0;
            if runtime.generation != shared.generation() {
                runtime = shared.current();
            }
            let timeouts = runtime.config.global.timeouts;
            if !served {
                let limit = timeouts.read_header.min(timeouts.idle);
                client
                    .read_head_until(&timeouts, &limits, deadline_after(Instant::now(), limit))
                    .await
            } else {
                client.read_head(&timeouts, &limits).await
            }
        };
        match head {
            HeadRead::Ready => {}
            HeadRead::Park => unreachable!("TLS does not park"),
            HeadRead::Closed => break,
            HeadRead::Timeout => {
                drop(hoisted_scratch.take());
                Box::pin(handle_head_timeout(&mut client, shutdown_limit)).await;
                break;
            }
            HeadRead::Invalid(e) => {
                drop(hoisted_scratch.take());
                Box::pin(handle_invalid_head(&mut client, e, shutdown_limit)).await;
                break;
            }
        }
        client.enter_active();
        if runtime.generation != shared.generation() {
            runtime = shared.current();
        }
        let timeouts = runtime.config.global.timeouts;
        client.configure_write_watch_for_generation(runtime.generation, &timeouts);
        if !shutting_down && shutdown_rx.has_changed().unwrap_or(true) {
            shutting_down = *shutdown_rx.borrow_and_update();
        }
        let shed_keep_alive =
            crate::workers::should_shed_keep_alive() || client.stream.near_rekey_limit();
        if batch_count >= MAX_BATCH_REUSE {
            batch_now = None;
            batch_count = 0;
        }
        let prev_batch = batch_now.is_some();
        let keep_alive = match try_h1_fast(
            shutting_down,
            shed_keep_alive,
            &runtime,
            &client,
            &mut last_host,
            &mut batch_now,
        ) {
            Some(H1FastDispatch::Static {
                hit,
                head_only,
                keep_alive,
            }) => {
                hoisted_scratch = None;
                if batch_now.is_some() {
                    batch_count = if prev_batch { batch_count + 1 } else { 1 };
                }
                let Ok(bytes_out) = send_h1_fast_static(
                    &mut client,
                    &hit,
                    &alt_svc_h1,
                    head_only,
                    keep_alive,
                    timeouts.body_idle,
                )
                .await
                else {
                    break;
                };
                if bytes_out > 0 || client.last_write_yielded() {
                    batch_now = None;
                    batch_count = 0;
                }
                keep_alive
            }
            Some(H1FastDispatch::Module(fast_mod)) => {
                batch_now = None;
                batch_count = 0;
                match serve_h1_fast_module_with_scratch(
                    &mut client,
                    fast_mod,
                    &alt_svc_h1,
                    &timeouts,
                    &mut hoisted_scratch,
                )
                .await
                {
                    Ok((keep_alive, _async_started)) => keep_alive,
                    Err(_) => break,
                }
            }
            Some(H1FastDispatch::ModulePanicked { site_headers }) => {
                drop(hoisted_scratch.take());
                let _ = send_fast_module_error(
                    &mut client,
                    500,
                    site_headers,
                    false,
                    timeouts.body_idle,
                )
                .await;
                break;
            }
            None => {
                hoisted_scratch = None;
                batch_now = None;
                batch_count = 0;
                let started = (runtime.config.global.access_log && caph_obs::log::access_enabled())
                    .then(Instant::now);
                let outcome = match serve_request_boxed(&shared, &runtime, &mut client).await {
                    Ok(outcome) => outcome,
                    Err(_) => break, // the client connection failed mid-response
                };
                if let Some(started) = started {
                    log_access(&client, &runtime, &outcome, started);
                }
                outcome.keep_alive
            }
        };
        client.leave_active();
        served = true;
        if client.buf.is_empty() {
            hoisted_scratch = None;
            batch_now = None;
            batch_count = 0;
        }
        // A response that promised keep-alive is honored even when shutdown
        // began meanwhile: closing now would race the client's next request
        // (RFC 9112 section 9.6 wants the close announced). That request is
        // answered with `Connection: close`; the drain bounds the wait.
        if !keep_alive || client.was_aborted_slow() {
            break;
        }
    }
    drop(hoisted_scratch);
    client.leave_active();
    finish_connection_stream(&mut client, shutdown_limit).await;
}

#[cold]
#[inline(never)]
async fn finish_connection_stream<S: Stream>(client: &mut Client<S>, shutdown_limit: Duration) {
    if client.was_aborted_slow() {
        if let Some(fd) = client.stream.raw_fd() {
            let _ = caph_sys::set_linger_abort(fd);
        }
        return;
    }
    // RFC 8446 section 6.1: bound close_notify so a stalled peer cannot hold slots.
    let _ = tokio::time::timeout(shutdown_limit, shutdown(&mut client.stream)).await;
}

/// Answers a request we could not even parse, then the connection closes.
/// Returns `true` if the response flushed cleanly within the timeout.
#[cold]
#[inline(never)]
async fn reject_within<S: Stream>(client: &mut Client<S>, status: u16, limit: Duration) -> bool {
    let vars = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme: client.info.scheme(),
        remote_host: "",
    };
    matches!(
        tokio::time::timeout(
            limit,
            local::send(client, &Local::error(status, None), &[], &vars, false),
        )
        .await,
        Ok(Ok(_))
    )
}

/// Initial capacity of a pooled per-request routing buffer: fits typical
/// canonical target, host header, lowercased host, and IPv6 remote without
/// reallocating.
const ROUTING_BUF_INIT_CAP: usize = 256;
/// Buffers grown beyond this capacity (e.g. multi-KiB targets) are kept out of
/// the small per-thread pool.
const ROUTING_BUF_MAX_CAP: usize = 1024;
/// Upper capacity bound for the single per-worker reusable large routing slot
/// (eliminating repeated heap alloc/free churn on multi-KiB percent-encoded
/// targets without pinning large buffers in the 64-entry small pool).
const LARGE_ROUTING_MAX_CAP: usize = 32 * 1024;
/// Maximum idle routing buffers kept per worker thread.
const ROUTING_POOL_PER_THREAD: usize = 64;
/// Upper retained capacity per Vec inside the thread-local target parse scratch
/// (`Limits::default().max_target_bytes` is 8 KiB).
const TARGET_SCRATCH_MAX_CAP: usize = 16 * 1024;

thread_local! {
    static ROUTING_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static LARGE_ROUTING_SLOT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    static TARGET_SCRATCH: RefCell<TargetScratch> = const { RefCell::new(TargetScratch::new()) };
}

fn take_routing_buf(hint: usize) -> Vec<u8> {
    if hint > ROUTING_BUF_MAX_CAP && hint <= LARGE_ROUTING_MAX_CAP {
        if let Some(mut buf) = LARGE_ROUTING_SLOT.with(|slot| slot.borrow_mut().take()) {
            if buf.capacity() < hint {
                buf.reserve(hint);
            }
            return buf;
        }
        return Vec::with_capacity(hint);
    }
    ROUTING_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(ROUTING_BUF_INIT_CAP))
}

fn give_back_routing_buf(mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if cap == 0 {
        return;
    }
    buf.clear();
    #[cfg(feature = "idle-profile")]
    if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
        return;
    }
    if cap <= ROUTING_BUF_MAX_CAP {
        // `try_with`: during thread teardown the pool may already be gone.
        let _ = ROUTING_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < ROUTING_POOL_PER_THREAD {
                pool.push(buf);
            }
        });
    } else if cap <= LARGE_ROUTING_MAX_CAP {
        let _ = LARGE_ROUTING_SLOT.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_none_or(|cur| cur.capacity() < cap) {
                *slot = Some(buf);
            }
        });
    }
}

/// Reusable thread-local scratch buffers for non-canonical request-target
/// normalization (`percent-decode-quadratic`, dot segments, path parameters,
/// and absolute-form URIs), eliminating per-request heap allocations while
/// enforcing the exact fail-closed RFC 3986 rules of `caph_http::uri`.
struct TargetScratch {
    dec_bytes: Vec<u8>,
    dec_encoded: Vec<bool>,
    segments: Vec<Range<usize>>,
    norm_bytes: Vec<u8>,
    norm_encoded: Vec<bool>,
    encoded_path: Vec<u8>,
    route_path: Vec<u8>,
    authority: Vec<u8>,
}

impl TargetScratch {
    const fn new() -> Self {
        Self {
            dec_bytes: Vec::new(),
            dec_encoded: Vec::new(),
            segments: Vec::new(),
            norm_bytes: Vec::new(),
            norm_encoded: Vec::new(),
            encoded_path: Vec::new(),
            route_path: Vec::new(),
            authority: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.dec_bytes.clear();
        self.dec_encoded.clear();
        self.segments.clear();
        self.norm_bytes.clear();
        self.norm_encoded.clear();
        self.encoded_path.clear();
        self.route_path.clear();
        self.authority.clear();
    }

    fn trim_oversized(&mut self) {
        fn trim_u8(v: &mut Vec<u8>) {
            if v.capacity() > TARGET_SCRATCH_MAX_CAP {
                v.clear();
                v.shrink_to(TARGET_SCRATCH_MAX_CAP);
            }
        }
        trim_u8(&mut self.dec_bytes);
        if self.dec_encoded.capacity() > TARGET_SCRATCH_MAX_CAP {
            self.dec_encoded.clear();
            self.dec_encoded.shrink_to(TARGET_SCRATCH_MAX_CAP);
        }
        if self.segments.capacity() > 1024 {
            self.segments.clear();
            self.segments.shrink_to(256);
        }
        trim_u8(&mut self.norm_bytes);
        if self.norm_encoded.capacity() > TARGET_SCRATCH_MAX_CAP {
            self.norm_encoded.clear();
            self.norm_encoded.shrink_to(TARGET_SCRATCH_MAX_CAP);
        }
        trim_u8(&mut self.encoded_path);
        trim_u8(&mut self.route_path);
        if self.authority.capacity() > 1024 {
            self.authority.clear();
            self.authority.shrink_to(256);
        }
    }
}

/// Borrowed view over a parsed request target, backed either directly by the
/// request's raw bytes (canonical origin-form) or by [`TARGET_SCRATCH`].
#[derive(Clone, Copy)]
struct TargetView<'a> {
    form: TargetForm,
    canonical_raw: Option<(&'a str, usize)>,
    path: &'a [u8],
    route_path: &'a [u8],
    encoded_path: &'a str,
    query: Option<&'a str>,
    authority: Option<&'a str>,
}

#[inline]
fn canonical_origin_ref(raw: &[u8]) -> Option<(&str, usize)> {
    if raw.first() != Some(&b'/') {
        return None;
    }
    let mut prev_slash = true;
    let mut path_len = raw.len();
    for (i, &b) in raw.iter().enumerate().skip(1) {
        if b == b'?' {
            path_len = i;
            break;
        }
        if b == b'/' {
            if prev_slash {
                return None;
            }
            prev_slash = true;
        } else if b == b'.' && prev_slash {
            return None;
        } else if caph_http::uri::is_canonical_pchar(b) {
            prev_slash = false;
        } else {
            return None;
        }
    }
    if path_len < raw.len() {
        let query = &raw[path_len + 1..];
        if !query
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && b != b'#')
        {
            return None;
        }
    }
    let text = std::str::from_utf8(raw).ok()?;
    Some((text, path_len))
}

#[inline]
fn is_uri_pchar(b: u8) -> bool {
    caph_http::uri::is_canonical_pchar(b) || b == b';'
}

#[inline]
fn is_uri_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_http_scheme(raw: &[u8]) -> Option<&[u8]> {
    for scheme in [&b"http://"[..], b"https://"] {
        if raw.len() >= scheme.len() && raw[..scheme.len()].eq_ignore_ascii_case(scheme) {
            return Some(&raw[scheme.len()..]);
        }
    }
    None
}

/// Parses a non-canonical request target using reusable thread-local scratch
/// buffers (`parse_target_slow` equivalent with zero per-request heap churn).
#[cold]
#[inline(never)]
fn parse_target_slow<'a>(
    raw: &'a [u8],
    scratch: &'a mut TargetScratch,
) -> Result<TargetView<'a>, ()> {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    scratch.clear();
    if raw == b"*" {
        return Ok(TargetView {
            form: TargetForm::Asterisk,
            canonical_raw: None,
            path: b"*",
            route_path: b"*",
            encoded_path: "*",
            query: None,
            authority: None,
        });
    }
    let (form, has_authority, rest) = if raw.first() == Some(&b'/') {
        (TargetForm::Origin, false, raw)
    } else if let Some(after) = strip_http_scheme(raw) {
        let end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        let authority = &after[..end];
        if !valid_authority(authority) {
            return Err(());
        }
        scratch
            .authority
            .extend(authority.iter().map(u8::to_ascii_lowercase));
        (TargetForm::Absolute, true, &after[end..])
    } else if raw.contains(&b':') && !raw.contains(&b'/') {
        if !valid_authority(raw) {
            return Err(());
        }
        scratch
            .authority
            .extend(raw.iter().map(u8::to_ascii_lowercase));
        let authority = std::str::from_utf8(&scratch.authority).map_err(|_| ())?;
        return Ok(TargetView {
            form: TargetForm::Authority,
            canonical_raw: None,
            path: b"",
            route_path: b"",
            encoded_path: "",
            query: None,
            authority: Some(authority),
        });
    } else {
        return Err(());
    };

    let (raw_path, raw_query) = match rest.iter().position(|&b| b == b'?') {
        Some(q) => (&rest[..q], Some(&rest[q + 1..])),
        None => (rest, None),
    };
    let raw_path: &[u8] = if raw_path.is_empty() { b"/" } else { raw_path };

    let query = match raw_query {
        Some(q) => {
            if !q.iter().all(|&b| (0x21..=0x7e).contains(&b) && b != b'#') {
                return Err(());
            }
            Some(std::str::from_utf8(q).map_err(|_| ())?)
        }
        None => None,
    };

    // 1. Single-pass percent decode into reusable scratch.
    let mut i = 0usize;
    while i < raw_path.len() {
        let b = raw_path[i];
        if b == b'%' {
            let (Some(hi), Some(lo)) = (
                raw_path.get(i + 1).and_then(|&h| hex_nibble(h)),
                raw_path.get(i + 2).and_then(|&l| hex_nibble(l)),
            ) else {
                return Err(());
            };
            let decoded = (hi << 4) | lo;
            match decoded {
                b'/' | b'\\' | b'?' | b'#' | 0x00..=0x1f | 0x7f => return Err(()),
                _ => {
                    scratch.dec_bytes.push(decoded);
                    scratch.dec_encoded.push(true);
                }
            }
            i += 3;
        } else if b == b'/' || is_uri_pchar(b) {
            scratch.dec_bytes.push(b);
            scratch.dec_encoded.push(false);
            i += 1;
        } else {
            return Err(());
        }
    }

    // 2. Fail-closed dot-segment removal into reusable scratch.
    let mut trailing_slash = false;
    let mut start = 1usize;
    let dec_len = scratch.dec_bytes.len();
    for end in 1..=dec_len {
        if end != dec_len && scratch.dec_bytes[end] != b'/' {
            continue;
        }
        let range = start..end;
        start = end + 1;
        let segment = &scratch.dec_bytes[range.clone()];
        trailing_slash = false;
        match segment {
            b"" | b"." => trailing_slash = true,
            b".." => {
                if scratch.segments.pop().is_none() {
                    return Err(());
                }
                trailing_slash = true;
            }
            _ => {
                let name = segment.split(|&b| b == b';').next().unwrap_or_default();
                if matches!(name, b"." | b"..") || name.is_empty() {
                    return Err(());
                }
                scratch.segments.push(range);
            }
        }
    }
    for range in &scratch.segments {
        scratch.norm_bytes.push(b'/');
        scratch.norm_encoded.push(false);
        scratch
            .norm_bytes
            .extend_from_slice(&scratch.dec_bytes[range.clone()]);
        scratch
            .norm_encoded
            .extend_from_slice(&scratch.dec_encoded[range.clone()]);
    }
    if scratch.norm_bytes.is_empty() || trailing_slash {
        scratch.norm_bytes.push(b'/');
        scratch.norm_encoded.push(false);
    }

    // 3. Re-encode into reusable scratch (unreserved decoded, reserved stays encoded).
    for (&b, &was_encoded) in scratch.norm_bytes.iter().zip(&scratch.norm_encoded) {
        let keep_raw = if was_encoded {
            is_uri_unreserved(b)
        } else {
            b == b'/' || is_uri_pchar(b)
        };
        if keep_raw {
            scratch.encoded_path.push(b);
        } else {
            scratch.encoded_path.push(b'%');
            scratch.encoded_path.push(HEX_UPPER[usize::from(b >> 4)]);
            scratch.encoded_path.push(HEX_UPPER[usize::from(b & 0x0f)]);
        }
    }

    // 4. Strip raw `;` segment parameters into reusable scratch for routing.
    let mut in_parameters = false;
    for (&b, &was_encoded) in scratch.norm_bytes.iter().zip(&scratch.norm_encoded) {
        match b {
            b'/' => {
                in_parameters = false;
                scratch.route_path.push(b);
            }
            b';' if !was_encoded => in_parameters = true,
            _ if !in_parameters => scratch.route_path.push(b),
            _ => {}
        }
    }

    let encoded_path = std::str::from_utf8(&scratch.encoded_path).map_err(|_| ())?;
    let authority = if has_authority {
        Some(std::str::from_utf8(&scratch.authority).map_err(|_| ())?)
    } else {
        None
    };
    Ok(TargetView {
        form,
        canonical_raw: None,
        path: &scratch.norm_bytes,
        route_path: &scratch.route_path,
        encoded_path,
        query,
        authority,
    })
}

/// Parses `raw` either via the zero-copy canonical fast path or into
/// [`TARGET_SCRATCH`], invoking `f` with the borrowed [`TargetView`] before
/// releasing the thread-local scratch borrow.
fn with_parsed_target<R>(raw: &[u8], f: impl FnOnce(TargetView<'_>) -> R) -> Result<R, ()> {
    if let Some((text, path_len)) = canonical_origin_ref(raw) {
        let path_bytes = &text.as_bytes()[..path_len];
        let view = TargetView {
            form: TargetForm::Origin,
            canonical_raw: Some((text, path_len)),
            path: path_bytes,
            route_path: path_bytes,
            encoded_path: &text[..path_len],
            query: (path_len < text.len()).then(|| &text[path_len + 1..]),
            authority: None,
        };
        return Ok(f(view));
    }
    TARGET_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let res = parse_target_slow(raw, &mut scratch).map(f);
        scratch.trim_oversized();
        res
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.start as usize..self.end as usize]
    }

    fn text(self, buf: &[u8]) -> &str {
        std::str::from_utf8(self.slice(buf)).expect("utf-8 span in RequestBuf")
    }
}

/// Contiguous, worker-pooled storage for the request-derived slices that must
/// outlive borrowing `client` when handlers take `&mut D`.
struct RequestBuf {
    data: Vec<u8>,
    base_len: u32,
    host_header: Span,
    host: Span,
    remote: Span,
    path: Span,
    route_path: Span,
    encoded: Span,
    query: Option<Span>,
    forward: Span,
}

impl Drop for RequestBuf {
    fn drop(&mut self) {
        give_back_routing_buf(std::mem::take(&mut self.data));
    }
}

impl RequestBuf {
    #[cfg(test)]
    fn from_request(
        host_header: &[u8],
        host: &str,
        remote: &str,
        target: &ParsedTarget<'_>,
    ) -> RequestBuf {
        let view = match target {
            ParsedTarget::Canonical { raw, path_len } => TargetView {
                form: TargetForm::Origin,
                canonical_raw: Some((raw, *path_len)),
                path: &raw.as_bytes()[..*path_len],
                route_path: &raw.as_bytes()[..*path_len],
                encoded_path: &raw[..*path_len],
                query: (*path_len < raw.len()).then(|| &raw[*path_len + 1..]),
                authority: None,
            },
            ParsedTarget::Owned(owned) => TargetView {
                form: owned.form,
                canonical_raw: None,
                path: &owned.path,
                route_path: &owned.route_path,
                encoded_path: &owned.encoded_path,
                query: owned.query.as_deref(),
                authority: owned.authority.as_deref(),
            },
        };
        Self::from_view(host_header, host, remote, &view)
    }

    fn from_view(
        host_header: &[u8],
        host: &str,
        remote: &str,
        target: &TargetView<'_>,
    ) -> RequestBuf {
        let mut hint = host_header.len() + host.len() + remote.len() + target.encoded_path.len();
        if let Some(q) = target.query {
            hint += 1 + q.len();
        }
        if target.path != target.encoded_path.as_bytes() {
            hint += target.path.len();
        }
        if target.route_path != target.path {
            hint += target.route_path.len();
        }
        let mut req = RequestBuf {
            data: take_routing_buf(hint),
            base_len: 0,
            host_header: Span::default(),
            host: Span::default(),
            remote: Span::default(),
            path: Span::default(),
            route_path: Span::default(),
            encoded: Span::default(),
            query: None,
            forward: Span::default(),
        };
        req.host_header = req.push_bytes(host_header);
        req.host = req.push_bytes(host.as_bytes());
        req.remote = req.push_bytes(remote.as_bytes());
        req.base_len = u32::try_from(req.data.len()).expect("routing buffer exceeded 4 GiB");
        req.set_target_view(target, false);
        req
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Span {
        let start = u32::try_from(self.data.len()).expect("routing buffer exceeded 4 GiB");
        self.data.extend_from_slice(bytes);
        let end = u32::try_from(self.data.len()).expect("routing buffer exceeded 4 GiB");
        Span { start, end }
    }

    #[cfg(test)]
    fn set_target(&mut self, target: &ParsedTarget<'_>, preserve_query: bool) {
        let view = match target {
            ParsedTarget::Canonical { raw, path_len } => TargetView {
                form: TargetForm::Origin,
                canonical_raw: Some((raw, *path_len)),
                path: &raw.as_bytes()[..*path_len],
                route_path: &raw.as_bytes()[..*path_len],
                encoded_path: &raw[..*path_len],
                query: (*path_len < raw.len()).then(|| &raw[*path_len + 1..]),
                authority: None,
            },
            ParsedTarget::Owned(owned) => TargetView {
                form: owned.form,
                canonical_raw: None,
                path: &owned.path,
                route_path: &owned.route_path,
                encoded_path: &owned.encoded_path,
                query: owned.query.as_deref(),
                authority: owned.authority.as_deref(),
            },
        };
        self.set_target_view(&view, preserve_query);
    }

    fn set_target_view(&mut self, target: &TargetView<'_>, preserve_query: bool) {
        if preserve_query
            && target.query.is_none()
            && let Some(old_query) = self.query
        {
            // Relocate the existing query in place so chained rewrites never
            // accumulate dead target bytes or push the buffer past the pool cap.
            let base = self.base_len as usize;
            let enc_bytes = target.encoded_path.as_bytes();
            let old_q_start = old_query.start as usize;
            let old_q_end = old_query.end as usize;
            let old_q_len = old_q_end - old_q_start;
            let enc_end = base + enc_bytes.len();
            let new_q_start = enc_end + 1;
            let new_q_end = new_q_start + old_q_len;
            if self.data.len() < new_q_end {
                self.data.resize(new_q_end, 0);
            }
            self.data.copy_within(old_q_start..old_q_end, new_q_start);
            self.data[base..enc_end].copy_from_slice(enc_bytes);
            self.data[enc_end] = b'?';
            self.data.truncate(new_q_end);
            let enc = Span {
                start: self.base_len,
                end: u32::try_from(enc_end).expect("routing buffer exceeded 4 GiB"),
            };
            let q_start = u32::try_from(new_q_start).expect("routing buffer exceeded 4 GiB");
            let q_end = u32::try_from(new_q_end).expect("routing buffer exceeded 4 GiB");
            let path = if target.path == enc_bytes {
                enc
            } else {
                self.push_bytes(target.path)
            };
            let route_path = if target.route_path == target.path {
                path
            } else {
                self.push_bytes(target.route_path)
            };
            self.path = path;
            self.route_path = route_path;
            self.encoded = enc;
            self.query = Some(Span {
                start: q_start,
                end: q_end,
            });
            self.forward = Span {
                start: enc.start,
                end: q_end,
            };
            return;
        }

        self.data.truncate(self.base_len as usize);
        if let Some((raw, path_len)) = target.canonical_raw {
            let full = self.push_bytes(raw.as_bytes());
            let path_end =
                full.start + u32::try_from(path_len).expect("routing buffer exceeded 4 GiB");
            let path = Span {
                start: full.start,
                end: path_end,
            };
            self.path = path;
            self.route_path = path;
            self.encoded = path;
            self.query = (path_len < raw.len()).then_some(Span {
                start: path_end + 1,
                end: full.end,
            });
            self.forward = full;
        } else {
            let enc = self.push_bytes(target.encoded_path.as_bytes());
            let (query, forward) = match target.query {
                Some(q) => {
                    self.data.push(b'?');
                    let q_span = self.push_bytes(q.as_bytes());
                    (
                        Some(q_span),
                        Span {
                            start: enc.start,
                            end: q_span.end,
                        },
                    )
                }
                None => (None, enc),
            };
            let path = if target.path == target.encoded_path.as_bytes() {
                enc
            } else {
                self.push_bytes(target.path)
            };
            let route_path = if target.route_path == target.path {
                path
            } else {
                self.push_bytes(target.route_path)
            };
            self.path = path;
            self.route_path = route_path;
            self.encoded = enc;
            self.query = query;
            self.forward = forward;
        }
    }

    fn host_header(&self) -> &[u8] {
        self.host_header.slice(&self.data)
    }

    fn host(&self) -> &str {
        self.host.text(&self.data)
    }

    fn remote(&self) -> &str {
        self.remote.text(&self.data)
    }

    fn path(&self) -> &[u8] {
        self.path.slice(&self.data)
    }

    fn route_path(&self) -> &[u8] {
        self.route_path.slice(&self.data)
    }

    fn encoded(&self) -> &str {
        self.encoded.text(&self.data)
    }

    fn query(&self) -> Option<&str> {
        self.query.map(|q| q.text(&self.data))
    }

    fn forward_target(&self) -> &str {
        self.forward.text(&self.data)
    }

    fn vars(&self, scheme: &'static str) -> RequestVars<'_> {
        RequestVars {
            path: self.encoded(),
            query: self.query(),
            host: self.host(),
            scheme,
            remote_host: self.remote(),
        }
    }
}

enum EarlyResponse {
    Error(u16, bool),
    OptionsOk,
    Http01(String),
}

/// Parses and validates target, host, HTTP-01 challenge, and TLS SNI while
/// borrowing directly from `client` (or reusable thread-local scratch on
/// non-canonical targets), then packs the detached routing slices into one
/// pooled buffer before any `.await` so no target scratch ever lives inside
/// the `serve_request` future.
fn prepare_request<D: Downstream>(
    shared: &Shared,
    config: &caph_config::Config,
    client: &D,
    keep_alive: bool,
) -> Result<(usize, RequestBuf, bool), EarlyResponse> {
    if client.head().method() == b"CONNECT" {
        // A reverse proxy never tunnels arbitrary destinations.
        return Err(EarlyResponse::Error(405, false));
    }
    let Ok(res) = with_parsed_target(client.head().target(), |target| {
        match target.form {
            TargetForm::Authority => return Err(EarlyResponse::Error(405, false)),
            TargetForm::Asterisk if client.head().method() == b"OPTIONS" => {
                return Err(EarlyResponse::OptionsOk);
            }
            TargetForm::Asterisk => return Err(EarlyResponse::Error(400, false)),
            TargetForm::Origin | TargetForm::Absolute => {}
        }

        // RFC 8555 section 8.3: HTTP-01 validation arrives over plain HTTP for
        // any of our names, so answer it before host routing or HTTPS redirects.
        if !client.info().tls
            && !client.is_extended_connect()
            && matches!(client.head().method(), b"GET" | b"HEAD")
            && let Some(key_authorization) =
                shared.acme.challenges.http01_response(target.encoded_path)
        {
            return Err(EarlyResponse::Http01(key_authorization));
        }

        // RFC 9112 section 3.2.2 / RFC 9110 section 7.2: validate authority syntax
        // strictly (no `..`, multi-dot, or leading-zero ports), and fail closed
        // when an HTTP/1.1 absolute-form target disagrees with the Host header.
        // HTTP/1.0 and HTTP/1.1 `Host` headers are already validated by
        // `RequestHead::parse` via the same `valid_host` check.
        let raw_host = match target.authority {
            Some(authority) => {
                let auth = authority.as_bytes();
                if !valid_authority(auth) {
                    return Err(EarlyResponse::Error(400, false));
                }
                if let Some(hdr) = client.head().host()
                    && !same_authority(hdr, auth, client.info().scheme())
                {
                    return Err(EarlyResponse::Error(400, false));
                }
                auth
            }
            None => {
                let hdr = client.head().host().unwrap_or_default();
                if !hdr.is_empty()
                    && !matches!(client.protocol(), Protocol::Http10 | Protocol::Http11)
                    && !valid_authority(hdr)
                {
                    return Err(EarlyResponse::Error(400, false));
                }
                hdr
            }
        };
        // Prevent arbitrary port injection (`Host: example.com:1337`) from
        // untrusted clients into upstream Host / X-Forwarded-Host / cache keys.
        let trusted = config.global.trusts(client.info().peer);
        if !trusted
            && let Some(explicit_port) = authority_port(raw_host)
            && explicit_port != client.info().port
            && explicit_port != client.info().local_port
        {
            return Err(EarlyResponse::Error(421, keep_alive));
        }
        let host = host_without_port(raw_host);
        let Some(site_index) = config
            .listener(client.info().port)
            .and_then(|l| l.hosts.lookup(&host))
        else {
            // RFC 9110 section 15.5.20: not a host this listener answers for.
            return Err(EarlyResponse::Error(421, keep_alive));
        };
        // RFC 9110 section 7.4: a TLS connection may only carry requests its
        // negotiated certificate covers. Enforce this for BOTH SNI and no-SNI
        // fallback connections against the leaf certificate DER captured at
        // connect time, while remaining compatible with live on-disk cert rotation
        // underneath open keep-alive connections: accept if the connect-time leaf
        // equals the live leaf for `host`, OR if the live cert for the connection's
        // SNI/fallback matches the live leaf for `host` AND the frozen connect-time
        // leaf covers `host` by X.509 SAN.
        if client.info().tls {
            let sni_matches = client
                .info()
                .sni
                .as_deref()
                .is_some_and(|sni| sni.eq_ignore_ascii_case(&host));
            if !sni_matches {
                let served = shared.certs_for_port(client.info().port).served();
                let live_host_leaf = served
                    .get(&host)
                    .and_then(|k| k.cert.first())
                    .map(|c| c.as_ref());
                let live_conn_leaf = match client.info().sni.as_deref() {
                    Some(sni) => served.get(sni),
                    None => served.default_cert(),
                }
                .and_then(|k| k.cert.first())
                .map(|c| c.as_ref());
                let allowed = match (client.info().leaf_cert_der.as_deref(), live_host_leaf) {
                    (Some(connect_leaf), Some(host_leaf)) => {
                        connect_leaf == host_leaf
                            || (live_conn_leaf == Some(host_leaf)
                                && caph_tls::x509::parse(connect_leaf)
                                    .is_ok_and(|info| info.covers(&host)))
                    }
                    (None, Some(host_leaf)) => live_conn_leaf == Some(host_leaf),
                    (_, None) => false,
                };
                if !allowed {
                    return Err(EarlyResponse::Error(421, false));
                }
            }
        }
        let req = RequestBuf::from_view(raw_host, &host, &client.info().remote, &target);
        Ok((site_index, req, trusted))
    }) else {
        return Err(EarlyResponse::Error(400, false));
    };
    res
}

/// Fast-path check for a canonical queryless ASCII origin-form path, reusing
/// [`caph_http::uri::is_canonical_origin_no_query`] so path safety rules can
/// never drift from `caph_http::uri` and non-canonical paths never allocate
/// before falling back to [`prepare_request`].
pub(crate) fn canonical_static_path(raw: &[u8]) -> Option<&[u8]> {
    caph_http::uri::is_canonical_origin_no_query(raw).then_some(raw)
}

/// Shared zero-allocation static fast-path router and cache lookup used by
/// HTTP/1.1 (`server.rs`), inline HTTP/2 (`h2/mod.rs`), and inline HTTP/3
/// (`h3/`).
///
/// Enforces every routing, host/port/SNI, rate-limit, access-log, static-header,
/// and disk-following cache gate. Any ineligible condition or cache miss returns
/// `None` so the request falls seamlessly through to [`serve_request`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_fast_static(
    runtime: &Runtime,
    info: &ConnInfo,
    raw_target: &[u8],
    raw_host: &[u8],
    head_only: bool,
    can_stream: bool,
    accept_encoding: Option<&[u8]>,
    now: Instant,
) -> Option<files::FastStaticHit> {
    if runtime.config.global.access_log {
        return None;
    }
    let path = canonical_static_path(raw_target)?;
    if raw_host.is_empty() {
        return None;
    }

    let config = &runtime.config;
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no-SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so `shared.certs` lock stays off the hot path.
            return None;
        }
    }

    let site = &config.sites[site_index];
    if !site.rate_limits.is_empty() {
        return None;
    }
    if !crate::headers::is_static_response_rules(&site.response_headers) {
        return None;
    }

    // Exact first-match route walk; bail if any earlier Rewrite/Proxy/Respond/Redirect matches.
    let mut matched_route = None;
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Files(_) => {
                matched_route = Some(route_index);
                break;
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. }
            | Handler::Module(_) => return None,
        }
    }
    let route_index = matched_route?;

    let cache_key = files::FileCacheKey {
        instance: runtime.instance,
        generation: runtime.generation,
        site: site_index,
        route: route_index,
    };
    files::try_fast_static_hit(
        &files::FastStaticQuery {
            key: cache_key,
            path,
            head_only,
            can_stream,
            accept_encoding,
            encode: site.encode.as_ref(),
            rules: &site.response_headers,
        },
        now,
    )
}

/// Validates host/port/SNI and looks up `site_index` for fast-path routing
/// (cold cache-miss path for [`LastFastHost`]).
#[cold]
#[inline(never)]
fn resolve_fast_site_slow(
    config: &caph_config::Config,
    info: &ConnInfo,
    raw_host: &[u8],
) -> Option<usize> {
    if raw_host.is_empty() {
        return None;
    }
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no-SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so the cert store lock stays off the hot path.
            return None;
        }
    }
    Some(site_index)
}

enum H1FastDispatch<'r> {
    Static {
        hit: files::FastStaticHit,
        head_only: bool,
        keep_alive: bool,
    },
    Module(H1FastModuleMatch<'r>),
    ModulePanicked {
        site_headers: &'r [caph_config::HeaderOp],
    },
}

/// Unified HTTP/1.1 zero-allocation fast-path dispatcher for both static file
/// cache hits (`Handler::Files`) and in-process modules (`Handler::Module`).
///
/// Performs target splitting, host/port/SNI validation (amortized via
/// `last_host`), site-level checks, and route walking ONCE per request instead
/// of probing static and module separately. For static routes, multi-range
/// `Range` headers containing `,` (which `caph-files` already resolves to
/// `Outcome::Full` in O(1)) stay on the zero-alloc static fast path while
/// single-range requests bail to `serve_request` for exact `206 Partial Content`.
fn try_h1_fast<'r, S: Stream>(
    shutting_down: bool,
    shed_keep_alive: bool,
    runtime: &'r Runtime,
    client: &Client<S>,
    last_host: &mut LastFastHost,
    now: &mut Option<Instant>,
) -> Option<H1FastDispatch<'r>> {
    if shutting_down || runtime.config.global.access_log {
        return None;
    }
    let head = &client.head;
    if head.version() != Version::Http11 || head.expect_continue() || head.method() == b"CONNECT" {
        return None;
    }
    let raw_target = head.target();
    let (path, _query) = head.canonical_origin()?;
    let raw_host = head.host()?;

    let site_index = match last_host.lookup(runtime.generation, raw_host) {
        Some(index) => index,
        None => {
            let index = resolve_fast_site_slow(&runtime.config, &client.info, raw_host)?;
            last_host.record(runtime.generation, raw_host, index);
            index
        }
    };

    let site = &runtime.config.sites[site_index];
    if !site.rate_limits.is_empty()
        || !crate::headers::is_static_response_rules(&site.response_headers)
    {
        return None;
    }

    let has_query = path.len() < raw_target.len();
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Files(_) => {
                if has_query || !matches!(head.framing(), Framing::None | Framing::Length(0)) {
                    return None;
                }
                let head_only = match head.method() {
                    b"GET" => false,
                    b"HEAD" => true,
                    _ => return None,
                };
                let mut accept_encoding: Option<&[u8]> = None;
                let mut seen_range = false;
                for (name, value) in head.headers() {
                    match name.len() {
                        5 if name.eq_ignore_ascii_case(b"range") => {
                            // `caph-files::conditional::single_range` ignores
                            // multi-range requests (any `,`) as `Outcome::Full`.
                            // Keep single-range and duplicate `Range` headers
                            // on `serve_request` for exact `206 Partial Content`.
                            if seen_range || !value.contains(&b',') {
                                return None;
                            }
                            seen_range = true;
                        }
                        8 if name.eq_ignore_ascii_case(b"if-match")
                            || name.eq_ignore_ascii_case(b"if-range") =>
                        {
                            return None;
                        }
                        13 if name.eq_ignore_ascii_case(b"if-none-match") => return None,
                        15 if name.eq_ignore_ascii_case(b"accept-encoding") => {
                            if accept_encoding.replace(value).is_some() {
                                return None;
                            }
                        }
                        17 if name.eq_ignore_ascii_case(b"if-modified-since") => return None,
                        19 if name.eq_ignore_ascii_case(b"if-unmodified-since") => return None,
                        _ => {}
                    }
                }
                let cache_key = files::FileCacheKey {
                    instance: runtime.instance,
                    generation: runtime.generation,
                    site: site_index,
                    route: route_index,
                };
                let ts = *now.get_or_insert_with(Instant::now);
                let hit = files::try_fast_static_hit(
                    &files::FastStaticQuery {
                        key: cache_key,
                        path,
                        head_only,
                        can_stream: true,
                        accept_encoding,
                        encode: site.encode.as_ref(),
                        rules: &site.response_headers,
                    },
                    ts,
                )?;
                let keep_alive = head.keep_alive() && !shed_keep_alive;
                return Some(H1FastDispatch::Static {
                    hit,
                    head_only,
                    keep_alive,
                });
            }
            Handler::Module(_) => {
                if site.encode.is_some() {
                    return None;
                }
                let module = runtime.module(site_index, route_index)?;
                let bodyful = match head.framing() {
                    Framing::None | Framing::Length(0) => false,
                    Framing::Length(_) | Framing::Chunked => {
                        let Ok(accepts) = module::invoke_accepts_body(
                            module.as_ref(),
                            format_args!("h1 fast from {}", client.info.remote),
                            None,
                        ) else {
                            return Some(H1FastDispatch::ModulePanicked {
                                site_headers: &site.response_headers,
                            });
                        };
                        if !accepts {
                            return None;
                        }
                        true
                    }
                    Framing::UntilClose => return None,
                };
                let keep_alive = head.keep_alive() && !shed_keep_alive;
                return Some(H1FastDispatch::Module(H1FastModuleMatch {
                    module,
                    site_headers: &site.response_headers,
                    path_len: path.len(),
                    has_query,
                    bodyful,
                    head_only: head.method() == b"HEAD",
                    keep_alive,
                }));
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. } => return None,
        }
    }
    None
}

/// Emits a preformatted HTTP/1.1 static fast-path response via vectored I/O.
async fn send_h1_fast_static<S: Stream>(
    client: &mut Client<S>,
    hit: &files::FastStaticHit,
    alt_svc_h1: &[u8],
    head_only: bool,
    keep_alive: bool,
    idle: Duration,
) -> io::Result<u64> {
    let date_line = caph_codec::time::http_date_header_line();
    let tail: &[u8] = if keep_alive {
        b"\r\n"
    } else {
        b"Connection: close\r\n\r\n"
    };
    let head_slices: [&[u8]; 4] = [hit.h1_head(), &date_line, alt_svc_h1, tail];
    let body = hit.body.as_deref().unwrap_or(&[]);
    let chunk_size = if client.info.tls {
        files::h1_tls_static_chunk_size(body.len())
    } else {
        files::h1_static_chunk_size(body.len())
    };
    client
        .send_static_head_and_body(&head_slices, body, head_only, keep_alive, idle, chunk_size)
        .await
}

/// Resolved module route eligible for inline fast-path execution across
/// HTTP/1.1, HTTP/2, and HTTP/3.
pub(crate) struct FastModuleMatch<'r> {
    pub(crate) module: &'r Arc<dyn Module>,
    pub(crate) site_headers: &'r [caph_config::HeaderOp],
}

/// Shared zero-allocation module fast-path router used by HTTP/1.1 (`server.rs`),
/// inline HTTP/2 (`h2/mod.rs`), and inline HTTP/3 (`h3/conn.rs`).
///
/// Enforces every routing, host/port/SNI, rate-limit, access-log, static-header,
/// and compression gate. `path` must already be canonical origin-form (from
/// [`caph_http::uri::split_canonical_origin`]). Any ineligible condition returns `None` so the
/// request falls seamlessly through to [`serve_request`].
pub(crate) fn try_fast_module<'r>(
    runtime: &'r Runtime,
    info: &ConnInfo,
    path: &[u8],
    raw_host: &[u8],
) -> Option<FastModuleMatch<'r>> {
    if runtime.config.global.access_log || raw_host.is_empty() {
        return None;
    }
    let config = &runtime.config;
    let trusted = config.global.trusts(info.peer);
    if !trusted
        && let Some(explicit_port) = authority_port(raw_host)
        && explicit_port != info.port
        && explicit_port != info.local_port
    {
        return None;
    }
    let host = host_without_port(raw_host);
    let site_index = config.listener(info.port)?.hosts.lookup(&host)?;
    if info.tls {
        let Some(sni) = info.sni.as_deref() else {
            // Bail to slow path on no-SNI fallback connections so
            // `prepare_request` enforces RFC 9110 section 7.4 against the
            // negotiated leaf certificate.
            return None;
        };
        if !sni.eq_ignore_ascii_case(&host) {
            // Bail to slow path on SNI mismatch (including coalesced SAN certs)
            // so the cert store lock stays off the hot path.
            return None;
        }
    }
    let site = &config.sites[site_index];
    if !site.rate_limits.is_empty()
        || site.encode.is_some()
        || !crate::headers::is_static_response_rules(&site.response_headers)
    {
        return None;
    }
    let mut matched_route = None;
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(path) {
            continue;
        }
        match &route.handler {
            Handler::Module(_) => {
                matched_route = Some(route_index);
                break;
            }
            Handler::Rewrite { .. }
            | Handler::Proxy(_)
            | Handler::Respond { .. }
            | Handler::Redirect { .. }
            | Handler::Files(_) => return None,
        }
    }
    let route_index = matched_route?;
    let module = runtime.module(site_index, route_index)?;
    Some(FastModuleMatch {
        module,
        site_headers: &site.response_headers,
    })
}

struct H1FastModuleMatch<'r> {
    module: &'r Arc<dyn Module>,
    site_headers: &'r [caph_config::HeaderOp],
    path_len: usize,
    has_query: bool,
    bodyful: bool,
    head_only: bool,
    keep_alive: bool,
}

#[cold]
#[inline(never)]
async fn send_fast_module_error<S: Stream>(
    client: &mut Client<S>,
    status: u16,
    site_headers: &[caph_config::HeaderOp],
    keep_alive: bool,
    body_idle: Duration,
) -> io::Result<()> {
    let vars = RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme: client.info.scheme(),
        remote_host: "",
    };
    local::send_with_timeout(
        client,
        &Local::error(status, None),
        site_headers,
        &vars,
        keep_alive,
        body_idle,
    )
    .await?;
    Ok(())
}

enum BodyReadError {
    TooLarge,
    SlowOrTimeout,
    Malformed,
}

/// Reads a module request body through Caph's own [`Downstream`] / `h1::body`
/// decoder, enforcing `max_bytes` (`413` on exceed), `Expect: 100-continue`
/// (RFC 9110 section 10.1.1), and [`RateWatch`] slow-upload defense.
async fn read_module_body<D: Downstream>(
    client: &mut D,
    max_bytes: usize,
    timeouts: &ServerTimeouts,
    out: &mut Vec<u8>,
) -> Result<(), BodyReadError> {
    if let Framing::Length(n) = client.head().framing()
        && n > max_bytes as u64
    {
        return Err(BodyReadError::TooLarge);
    }
    if client.head().expect_continue() && client.continue_100().await.is_err() {
        return Err(BodyReadError::Malformed);
    }
    // Lazily initialize `RateWatch` only when the body actually waits for
    // network reads (`RateWatch::new` begins at full `max_credit`, so already
    // buffered bytes prior to the first stall need no credit adjustment).
    let mut rate: Option<RateWatch> = None;
    let idle = timeouts.body_idle;
    out.clear();
    loop {
        match client.try_next() {
            Ok(Next::Data(chunk)) => {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(BodyReadError::TooLarge);
                }
                if let Some(watch) = rate.as_mut() {
                    watch.credit_bytes(chunk.len());
                }
                out.extend_from_slice(chunk);
            }
            Ok(Next::End) => return Ok(()),
            Ok(Next::Wait) => {
                let watch = rate.get_or_insert_with(|| {
                    RateWatch::for_body_idle(timeouts.min_body_rate, timeouts.body_idle)
                });
                let wait = watch.next_wait(idle);
                let started = watch.is_enabled().then(Instant::now);
                match client.fill(wait).await {
                    Ok(()) => {
                        if let Some(started) = started
                            && !watch.charge(started.elapsed())
                        {
                            client.mark_aborted_slow();
                            return Err(BodyReadError::SlowOrTimeout);
                        }
                    }
                    Err(e) => {
                        if e.timed_out {
                            if watch.is_enabled() {
                                client.mark_aborted_slow();
                            }
                            return Err(BodyReadError::SlowOrTimeout);
                        }
                        return Err(BodyReadError::Malformed);
                    }
                }
            }
            Err(_) => return Err(BodyReadError::Malformed),
        }
    }
}

/// Maximum effective module response body size coalesced directly onto
/// `scratch.wire` for a single scalar watched write on plain TCP (avoiding `writev`).
const H1_COALESCE_BODY_MAX: usize = crate::h1_turn::H1_COALESCE_BODY_MAX;
/// Maximum total coalesced plain HTTP/1.1 module wire size (head + body).
const H1_COALESCE_WIRE_MAX: usize = crate::h1_turn::H1_COALESCE_WIRE_MAX;
/// Maximum effective HTTP/1.1 TLS (`S::NEEDS_FLUSH`) module response body size
/// coalesced onto `scratch.wire` (1 full TLS 1.3 plaintext record = 16 KiB) so
/// single-record TLS module responses issue one scalar `write_all` with zero
/// `rustls` vectored slice heap allocation.
const H1_TLS_COALESCE_BODY_MAX: usize = 16 * 1024;
/// Maximum total coalesced HTTP/1.1 TLS module wire size (16 KiB body plus up
/// to 4 KiB head).
const H1_TLS_COALESCE_WIRE_MAX: usize = H1_TLS_COALESCE_BODY_MAX + H1_COALESCE_WIRE_MAX;

enum FastModulePrepared {
    /// Complete response (head + optional small body) coalesced in `scratch.wire`.
    Contiguous,
    /// Head in `scratch.wire`, larger body in `scratch.resp.body` (vectored write).
    Vectored { suppress_body: bool },
    /// Body incomplete, chunked `> 4 KiB`, or awaiting `100-continue`.
    NeedAsyncBody,
    /// Synchronous request-body error (`413` / `400`).
    BodyError(u16),
    /// Module panicked; caller must discard the scratch and emit `500`.
    Panicked { keep_alive: bool },
}

#[inline]
fn finalize_h1_fast_module_wire(
    matched: &H1FastModuleMatch<'_>,
    alt_svc_h1: &[u8],
    scratch: &mut module::ModuleScratch,
    tls_coalesce: bool,
) -> FastModulePrepared {
    let status = module::sanitize_status(scratch.resp.status);
    let no_content_status = matches!(status, 204 | 304);
    let suppress_body = no_content_status || status == 205;
    let content_len = if suppress_body {
        0
    } else {
        scratch.resp.body.len()
    };
    format_h1_module_head(
        &mut scratch.wire,
        status,
        &scratch.resp,
        content_len,
        no_content_status,
        matched.site_headers,
        alt_svc_h1,
        matched.keep_alive,
    );
    let effective_body: &[u8] = if matched.head_only || suppress_body {
        &[]
    } else {
        &scratch.resp.body
    };
    let (body_max, wire_max) = if tls_coalesce {
        (H1_TLS_COALESCE_BODY_MAX, H1_TLS_COALESCE_WIRE_MAX)
    } else {
        (H1_COALESCE_BODY_MAX, H1_COALESCE_WIRE_MAX)
    };
    if effective_body.len() <= body_max
        && scratch.wire.len().saturating_add(effective_body.len()) <= wire_max
    {
        if !effective_body.is_empty() {
            scratch.wire.extend_from_slice(effective_body);
        }
        FastModulePrepared::Contiguous
    } else {
        FastModulePrepared::Vectored { suppress_body }
    }
}

/// Non-async hot path for HTTP/1.1 fast-path module requests: decodes complete
/// buffered length/chunked bodies zero-copy, invokes the module synchronously,
/// consumes the wire body bytes (including on caught panic), and formats the
/// response head (plus coalesced small body) into `scratch.wire`.
fn prepare_h1_fast_module_sync<S: Stream>(
    client: &mut Client<S>,
    matched: &H1FastModuleMatch<'_>,
    alt_svc_h1: &[u8],
    scratch: &mut module::ModuleScratch,
) -> FastModulePrepared {
    debug_assert!(
        scratch.is_clean(),
        "H1 fast module scratch must be clean before invoke"
    );
    let buffered = if matched.bodyful {
        let Ok(max_bytes) = module::invoke_max_body_bytes(
            matched.module.as_ref(),
            format_args!("h1 fast from {}", client.info.remote),
            None,
        ) else {
            return FastModulePrepared::Panicked { keep_alive: false };
        };
        match client.try_borrow_buffered_body(max_bytes, &mut scratch.req_body) {
            Ok(BufferedBody::NeedMore) => return FastModulePrepared::NeedAsyncBody,
            Ok(body) => body,
            Err(BufferedBodyError::TooLarge) => return FastModulePrepared::BodyError(413),
            Err(BufferedBodyError::Malformed) => return FastModulePrepared::BodyError(400),
        }
    } else {
        BufferedBody::Empty { consumed: 0 }
    };

    let Ok(accepts_empty_headers) = module::invoke_accepts_empty_headers(
        matched.module.as_ref(),
        format_args!("h1 fast from {}", client.info.remote),
        None,
    ) else {
        return FastModulePrepared::Panicked { keep_alive: false };
    };

    let (consumed, invoke_res) = {
        let raw_target = client.head.target();
        let path = &raw_target[..matched.path_len];
        let query = if matched.has_query {
            &raw_target[matched.path_len + 1..]
        } else {
            b""
        };
        let (body_slice, consumed): (&[u8], usize) = match buffered {
            BufferedBody::Empty { consumed } => (&[], consumed),
            BufferedBody::Borrowed {
                start,
                len,
                consumed,
            } => (&client.buf.as_slice()[start..start + len], consumed),
            BufferedBody::Collected { consumed } => (&scratch.req_body, consumed),
            BufferedBody::NeedMore => unreachable!("handled above"),
        };
        let headers = if accepts_empty_headers {
            ModuleHeaders::Empty
        } else {
            ModuleHeaders::Head(&client.head)
        };
        let req = ModuleRequest {
            method: client.head.method(),
            path,
            query,
            headers,
            body: body_slice,
            scheme: client.info.scheme(),
            port: client.info.port,
            remote: client.info.peer,
        };
        let res = module::invoke_module(
            matched.module.as_ref(),
            &req,
            &mut scratch.resp,
            format_args!("h1 fast from {}", client.info.remote),
            None,
        );
        (consumed, res)
    };

    // Consume buffered request wire bytes right after `Module::handle`
    // (including on panic) so keep-alive framing stays strictly aligned.
    client.finish_buffered_body(consumed);

    if invoke_res.is_err() {
        return FastModulePrepared::Panicked {
            keep_alive: matched.keep_alive,
        };
    }

    if !scratch.req_body.is_empty() {
        scratch.req_body.clear();
        if scratch.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
            scratch.req_body.shrink_to(module::MAX_RETAINED_CAPACITY);
        }
    }

    finalize_h1_fast_module_wire(matched, alt_svc_h1, scratch, S::NEEDS_FLUSH)
}

#[cold]
#[inline(never)]
async fn finish_h1_fast_module_cold<S: Stream>(
    client: &mut Client<S>,
    matched: H1FastModuleMatch<'_>,
    alt_svc_h1: &[u8],
    timeouts: &ServerTimeouts,
    scratch_slot: &mut Option<PooledModuleScratch>,
    prepared: FastModulePrepared,
) -> io::Result<(bool, Option<Instant>)> {
    let mut async_started = None;
    let prepared = match prepared {
        FastModulePrepared::NeedAsyncBody => {
            async_started = Some(Instant::now());
            let scratch: &mut module::ModuleScratch = scratch_slot
                .as_mut()
                .expect("scratch acquired before cold module path");
            let Ok(max_bytes) = module::invoke_max_body_bytes(
                matched.module.as_ref(),
                format_args!("h1 fast from {}", client.info.remote),
                None,
            ) else {
                if let Some(guard) = scratch_slot.take() {
                    guard.discard();
                }
                let _ = send_fast_module_error(
                    client,
                    500,
                    matched.site_headers,
                    false,
                    timeouts.body_idle,
                )
                .await;
                return Ok((false, async_started));
            };
            if let Err(err) =
                read_module_body(client, max_bytes, timeouts, &mut scratch.req_body).await
            {
                let status = match err {
                    BodyReadError::TooLarge => 413,
                    BodyReadError::SlowOrTimeout => 408,
                    BodyReadError::Malformed => 400,
                };
                let _ = send_fast_module_error(
                    client,
                    status,
                    matched.site_headers,
                    false,
                    timeouts.body_idle,
                )
                .await;
                return Ok((false, async_started));
            }
            let Ok(accepts_empty_headers) = module::invoke_accepts_empty_headers(
                matched.module.as_ref(),
                format_args!("h1 fast from {}", client.info.remote),
                None,
            ) else {
                if let Some(guard) = scratch_slot.take() {
                    guard.discard();
                }
                let _ = send_fast_module_error(
                    client,
                    500,
                    matched.site_headers,
                    false,
                    timeouts.body_idle,
                )
                .await;
                return Ok((false, async_started));
            };
            let raw_target = client.head.target();
            let path = &raw_target[..matched.path_len];
            let query = if matched.has_query {
                &raw_target[matched.path_len + 1..]
            } else {
                b""
            };
            let headers = if accepts_empty_headers {
                ModuleHeaders::Empty
            } else {
                ModuleHeaders::Head(&client.head)
            };
            let req = ModuleRequest {
                method: client.head.method(),
                path,
                query,
                headers,
                body: &scratch.req_body,
                scheme: client.info.scheme(),
                port: client.info.port,
                remote: client.info.peer,
            };
            if module::invoke_module(
                matched.module.as_ref(),
                &req,
                &mut scratch.resp,
                format_args!("h1 fast from {}", client.info.remote),
                None,
            )
            .is_err()
            {
                FastModulePrepared::Panicked {
                    keep_alive: matched.keep_alive,
                }
            } else {
                scratch.req_body.clear();
                if scratch.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
                    scratch.req_body.shrink_to(module::MAX_RETAINED_CAPACITY);
                }
                finalize_h1_fast_module_wire(&matched, alt_svc_h1, scratch, S::NEEDS_FLUSH)
            }
        }
        other => other,
    };

    match prepared {
        FastModulePrepared::Contiguous => {
            let scratch = scratch_slot
                .as_ref()
                .expect("scratch alive for contiguous send");
            client
                .send_contiguous_response(&scratch.wire, matched.keep_alive, timeouts.body_idle)
                .await?;
            Ok((matched.keep_alive, async_started))
        }
        FastModulePrepared::Vectored { suppress_body } => {
            let scratch = scratch_slot
                .as_ref()
                .expect("scratch alive for vectored send");
            let body: &[u8] = if suppress_body {
                &[]
            } else {
                &scratch.resp.body
            };
            let chunk_size = if client.info.tls {
                files::h1_tls_static_chunk_size(body.len())
            } else {
                files::h1_static_chunk_size(body.len())
            };
            client
                .send_static_head_and_body(
                    &[&scratch.wire],
                    body,
                    matched.head_only || suppress_body,
                    matched.keep_alive,
                    timeouts.body_idle,
                    chunk_size,
                )
                .await?;
            Ok((matched.keep_alive, async_started))
        }
        FastModulePrepared::BodyError(status) => {
            let _ = send_fast_module_error(
                client,
                status,
                matched.site_headers,
                false,
                timeouts.body_idle,
            )
            .await;
            Ok((false, async_started))
        }
        FastModulePrepared::Panicked { keep_alive } => {
            if let Some(guard) = scratch_slot.take() {
                guard.discard();
            }
            send_fast_module_error(
                client,
                500,
                matched.site_headers,
                keep_alive,
                timeouts.body_idle,
            )
            .await?;
            Ok((keep_alive, async_started))
        }
        FastModulePrepared::NeedAsyncBody => unreachable!("resolved above"),
    }
}

/// Runs an eligible HTTP/1.1 `Handler::Module` request inline on pooled
/// worker-local scratch buffers, coalescing single-record responses onto
/// `scratch.wire` for a single scalar watched write, handling larger vectored
/// responses inline, and outlining only cold async-body/error/panic
/// continuations. Returns `(keep_alive, async_body_started)`.
async fn serve_h1_fast_module_with_scratch<S: Stream>(
    client: &mut Client<S>,
    matched: H1FastModuleMatch<'_>,
    alt_svc_h1: &[u8],
    timeouts: &ServerTimeouts,
    scratch_slot: &mut Option<PooledModuleScratch>,
) -> io::Result<(bool, Option<Instant>)> {
    let scratch = match scratch_slot {
        Some(guard) => {
            guard.reset_inline();
            &mut **guard
        }
        None => &mut **scratch_slot.insert(PooledModuleScratch::take()),
    };
    match prepare_h1_fast_module_sync(client, &matched, alt_svc_h1, scratch) {
        FastModulePrepared::Contiguous => {
            let wire = &scratch_slot.as_ref().expect("scratch alive").wire;
            client
                .send_contiguous_response(wire, matched.keep_alive, timeouts.body_idle)
                .await?;
            Ok((matched.keep_alive, None))
        }
        FastModulePrepared::Vectored { suppress_body } => {
            let scratch = scratch_slot.as_ref().expect("scratch alive");
            let body: &[u8] = if suppress_body {
                &[]
            } else {
                &scratch.resp.body
            };
            let chunk_size = if client.info.tls {
                files::h1_tls_static_chunk_size(body.len())
            } else {
                files::h1_static_chunk_size(body.len())
            };
            client
                .send_static_head_and_body(
                    &[&scratch.wire],
                    body,
                    matched.head_only || suppress_body,
                    matched.keep_alive,
                    timeouts.body_idle,
                    chunk_size,
                )
                .await?;
            Ok((matched.keep_alive, None))
        }
        other => {
            Box::pin(finish_h1_fast_module_cold(
                client,
                matched,
                alt_svc_h1,
                timeouts,
                scratch_slot,
                other,
            ))
            .await
        }
    }
}

/// General `Handler::Module` execution path for `serve_request` (covers
/// `accessLog on`, `rateLimit`, `encode`, `HTTP/1.0`, `Expect: 100-continue`,
/// non-canonical targets, rewrites, and HTTP/2 or HTTP/3 requests carrying a
/// body or requiring request headers).
async fn serve_module_slow<D: Downstream>(
    client: &mut D,
    module: &Arc<dyn Module>,
    req: &RequestBuf,
    site: &caph_config::Site,
    scheme: &'static str,
    timeouts: &ServerTimeouts,
    mut keep_alive: bool,
) -> io::Result<Outcome> {
    let mut scratch_guard = PooledModuleScratch::take();
    let scratch = &mut *scratch_guard;
    let Ok(accepts_body) = module::invoke_accepts_body(
        module.as_ref(),
        format_args!(
            "{} from {}",
            client.protocol().as_str(),
            client.info().remote
        ),
        None,
    ) else {
        scratch_guard.discard();
        let vars = req.vars(scheme);
        let bytes_out = local::send_with_timeout(
            client,
            &Local::error(500, None),
            &site.response_headers,
            &vars,
            false,
            timeouts.body_idle,
        )
        .await?;
        return Ok(Outcome {
            status: 500,
            bytes_out,
            keep_alive: false,
            upstream: None,
        });
    };
    if accepts_body {
        let Ok(max_bytes) = module::invoke_max_body_bytes(
            module.as_ref(),
            format_args!(
                "{} from {}",
                client.protocol().as_str(),
                client.info().remote
            ),
            None,
        ) else {
            scratch_guard.discard();
            let vars = req.vars(scheme);
            let bytes_out = local::send_with_timeout(
                client,
                &Local::error(500, None),
                &site.response_headers,
                &vars,
                false,
                timeouts.body_idle,
            )
            .await?;
            return Ok(Outcome {
                status: 500,
                bytes_out,
                keep_alive: false,
                upstream: None,
            });
        };
        if let Err(err) = read_module_body(client, max_bytes, timeouts, &mut scratch.req_body).await
        {
            let status = match err {
                BodyReadError::TooLarge => 413,
                BodyReadError::SlowOrTimeout => 408,
                BodyReadError::Malformed => 400,
            };
            let vars = req.vars(scheme);
            let bytes_out = local::send_with_timeout(
                client,
                &Local::error(status, None),
                &site.response_headers,
                &vars,
                false,
                timeouts.body_idle,
            )
            .await?;
            return Ok(Outcome {
                status,
                bytes_out,
                keep_alive: false,
                upstream: None,
            });
        }
    } else {
        keep_alive = keep_alive && client.discard_body().await;
        scratch.req_body.clear();
    }

    let is_h1 = matches!(client.protocol(), Protocol::Http10 | Protocol::Http11);
    let accepts_empty_headers = if is_h1 {
        let Ok(empty) = module::invoke_accepts_empty_headers(
            module.as_ref(),
            format_args!(
                "{} from {}",
                client.protocol().as_str(),
                client.info().remote
            ),
            None,
        ) else {
            scratch_guard.discard();
            let vars = req.vars(scheme);
            let bytes_out = local::send_with_timeout(
                client,
                &Local::error(500, None),
                &site.response_headers,
                &vars,
                false,
                timeouts.body_idle,
            )
            .await?;
            return Ok(Outcome {
                status: 500,
                bytes_out,
                keep_alive: false,
                upstream: None,
            });
        };
        empty
    } else {
        false
    };

    scratch.resp.reset();
    let headers = if accepts_empty_headers {
        ModuleHeaders::Empty
    } else {
        ModuleHeaders::Head(client.head())
    };
    let mod_req = ModuleRequest {
        method: client.head().method(),
        path: req.path(),
        query: req.query().map_or(b"", str::as_bytes),
        headers,
        body: &scratch.req_body,
        scheme,
        port: client.info().port,
        remote: client.info().peer,
    };
    if module::invoke_module(
        module.as_ref(),
        &mod_req,
        &mut scratch.resp,
        format_args!(
            "{} from {}",
            client.protocol().as_str(),
            client.info().remote
        ),
        None,
    )
    .is_err()
    {
        scratch_guard.discard();
        let vars = req.vars(scheme);
        let bytes_out = local::send_with_timeout(
            client,
            &Local::error(500, None),
            &site.response_headers,
            &vars,
            keep_alive,
            timeouts.body_idle,
        )
        .await?;
        return Ok(Outcome {
            status: 500,
            bytes_out,
            keep_alive,
            upstream: None,
        });
    }
    scratch.req_body.clear();
    if scratch.req_body.capacity() > module::MAX_RETAINED_CAPACITY {
        scratch.req_body.shrink_to(module::MAX_RETAINED_CAPACITY);
    }

    let status = module::sanitize_status(scratch.resp.status);
    let content_type = module::valid_content_type(scratch.resp.content_type);
    let extra_headers: Vec<(&[u8], &[u8])> = scratch
        .resp
        .extra_headers
        .iter()
        .filter(|(name, value)| module::is_valid_module_header(name, value))
        .map(|(name, value)| (name.as_slice(), crate::headers::trim_ows(value)))
        .collect();
    let vars = req.vars(scheme);
    let local = Local {
        status,
        body: &scratch.resp.body,
        content_type,
        headers: &extra_headers,
        encode: site.encode.as_ref(),
        raw_body: true,
        ..Local::default()
    };
    let bytes_out = local::send_with_timeout(
        client,
        &local,
        &site.response_headers,
        &vars,
        keep_alive,
        timeouts.body_idle,
    )
    .await?;
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive,
        upstream: None,
    })
}

/// Routes one request and runs its handler, whatever protocol it came on.
pub async fn serve_request<D: Downstream>(
    shared: &Shared,
    runtime: &Runtime,
    client: &mut D,
) -> io::Result<Outcome> {
    let config = &runtime.config;
    let body_idle = config.global.timeouts.body_idle;
    let shed_keep_alive = matches!(client.protocol(), Protocol::Http10 | Protocol::Http11)
        && (crate::workers::should_shed_keep_alive() || client.near_rekey_limit());
    let keep_alive = client.head().keep_alive() && !shared.is_shutting_down() && !shed_keep_alive;
    let scheme = client.info().scheme();
    let empty_vars = || RequestVars {
        path: "/",
        query: None,
        host: "",
        scheme,
        remote_host: "",
    };

    let (site_index, mut req, trusted) = match prepare_request(shared, config, client, keep_alive) {
        Ok(ready) => ready,
        Err(EarlyResponse::Error(status, ka)) => {
            let vars = empty_vars();
            return respond_local(
                client,
                &Local::error(status, None),
                &[],
                &vars,
                ka,
                body_idle,
            )
            .await;
        }
        Err(EarlyResponse::OptionsOk) => {
            let vars = empty_vars();
            return respond_local(
                client,
                &Local {
                    status: 200,
                    ..Local::default()
                },
                &[],
                &vars,
                keep_alive,
                body_idle,
            )
            .await;
        }
        Err(EarlyResponse::Http01(key_authorization)) => {
            let vars = empty_vars();
            let local = Local {
                status: 200,
                body: key_authorization.as_bytes(),
                ..Local::default()
            };
            return respond_local(client, &local, &[], &vars, keep_alive, body_idle).await;
        }
    };

    let site = &config.sites[site_index];
    let mut charged_rules = ChargedRules::default();

    if !site.rate_limits.is_empty()
        && let Err(retry_after_secs) = check_rate_limit(
            runtime,
            site_index,
            site,
            req.route_path(),
            client,
            trusted,
            &mut charged_rules,
        )
    {
        return Box::pin(reject_rate_limited(
            client,
            &site.response_headers,
            &req,
            scheme,
            keep_alive,
            retry_after_secs,
            body_idle,
        ))
        .await;
    }

    // Routing ignores raw path parameters (`;x`), as Java upstreams do.
    for (route_index, route) in site.routes.iter().enumerate() {
        if !route.paths.matches(req.route_path()) {
            continue;
        }
        match &route.handler {
            Handler::Rewrite { to } => {
                let invalid_rewrite = {
                    let rendered = {
                        let vars = req.vars(scheme);
                        to.render_string(&vars)
                    };
                    match with_parsed_target(rendered.as_bytes(), |new_target| {
                        req.set_target_view(&new_target, true);
                    }) {
                        Ok(()) => false,
                        Err(()) => {
                            caph_obs::warn!(
                                "rewrite at {}:{} produced an invalid path `{rendered}`",
                                route.pos.file,
                                route.pos.line
                            );
                            true
                        }
                    }
                };
                if invalid_rewrite {
                    let vars = req.vars(scheme);
                    return respond_local(
                        client,
                        &Local::error(500, None),
                        &site.response_headers,
                        &vars,
                        false,
                        body_idle,
                    )
                    .await;
                }
                // Re-evaluate `rateLimit` rules whenever a rewrite moves the
                // request onto a path covered by a not-yet-charged rule so
                // rewrites cannot bypass path-scoped rate limits.
                if !site.rate_limits.is_empty()
                    && let Err(retry_after_secs) = check_rate_limit(
                        runtime,
                        site_index,
                        site,
                        req.route_path(),
                        client,
                        trusted,
                        &mut charged_rules,
                    )
                {
                    return Box::pin(reject_rate_limited(
                        client,
                        &site.response_headers,
                        &req,
                        scheme,
                        keep_alive,
                        retry_after_secs,
                        body_idle,
                    ))
                    .await;
                }
            }
            Handler::Proxy(spec) => {
                // RFC 9112 section 3.2: an HTTP/1.1 upstream request requires
                // a non-empty Host; fail closed on HTTP/1.0 requests lacking
                // Host unless `header_up Host` supplies one.
                if req.host_header().is_empty()
                    && !spec
                        .header_up
                        .iter()
                        .any(|op| op.name.eq_ignore_ascii_case("host"))
                {
                    let vars = req.vars(scheme);
                    return respond_local(
                        client,
                        &Local::error(400, None),
                        &site.response_headers,
                        &vars,
                        false,
                        body_idle,
                    )
                    .await;
                }
                let proxy = runtime
                    .proxy(site_index, route_index)
                    .expect("every proxy route has a runtime");
                let vars = req.vars(scheme);
                let request = Request {
                    target: req.forward_target(),
                    host_header: req.host_header(),
                    vars: &vars,
                    site_rules: &site.response_headers,
                    trusted,
                    body_idle,
                    min_body_rate: config.global.timeouts.min_body_rate,
                    keep_alive,
                    encode: site.encode.as_ref(),
                    cache: runtime.cache(site_index),
                };
                return Box::pin(forward::proxy(client, spec, proxy, &request)).await;
            }
            handler @ (Handler::Respond { .. }
            | Handler::Files(_)
            | Handler::Redirect { .. }
            | Handler::Module(_))
                if client.is_extended_connect() =>
            {
                // RFC 8441 section 4 / RFC 9220: only a proxy route can open a
                // WebSocket tunnel; local handlers must never answer 2xx or
                // act on the synthetic GET of an extended CONNECT.
                // RFC 9110 section 15.5.6: 405 MUST carry an Allow header.
                let allow: &[u8] = match handler {
                    Handler::Files(_) => b"GET, HEAD",
                    _ => b"GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS",
                };
                let vars = req.vars(scheme);
                let local = Local {
                    headers: &[(b"Allow", allow)],
                    ..Local::error(405, None)
                };
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    false,
                    body_idle,
                )
                .await;
            }
            Handler::Respond { status, body } => {
                let vars = req.vars(scheme);
                let rendered;
                let body = match body.as_literal() {
                    Some(text) => text,
                    None => {
                        rendered = body.render_string(&vars);
                        &rendered
                    }
                };
                let local = Local {
                    status: *status,
                    body: body.as_bytes(),
                    encode: site.encode.as_ref(),
                    ..Local::default()
                };
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    keep_alive,
                    body_idle,
                )
                .await;
            }
            Handler::Files(spec) => {
                let keep_alive = keep_alive && client.discard_body().await;
                let vars = req.vars(scheme);
                let request = files::FileRequest {
                    spec,
                    path: req.path(),
                    encoded: req.encoded(),
                    query: req.query(),
                    rules: &site.response_headers,
                    vars: &vars,
                    keep_alive,
                    idle: body_idle,
                    encode: site.encode.as_ref(),
                    cache_key: Some(files::FileCacheKey {
                        instance: runtime.instance,
                        generation: runtime.generation,
                        site: site_index,
                        route: route_index,
                    }),
                };
                return Box::pin(files::serve(client, &request)).await;
            }
            Handler::Redirect { to, status } => {
                let vars = req.vars(scheme);
                let location = to.render_string(&vars);
                let local = Local {
                    status: *status,
                    body: b"",
                    location: Some(&location),
                    ..Local::default()
                };
                return respond_local(
                    client,
                    &local,
                    &site.response_headers,
                    &vars,
                    keep_alive,
                    body_idle,
                )
                .await;
            }
            Handler::Module(_) => {
                let module = runtime
                    .module(site_index, route_index)
                    .expect("every module route is resolved at build time");
                return Box::pin(serve_module_slow(
                    client,
                    module,
                    &req,
                    site,
                    scheme,
                    &config.global.timeouts,
                    keep_alive,
                ))
                .await;
            }
        }
    }
    let vars = req.vars(scheme);
    respond_local(
        client,
        &Local::error(404, None),
        &site.response_headers,
        &vars,
        keep_alive,
        body_idle,
    )
    .await
}

/// Tracks which site `rateLimit` rule indices have already been charged for
/// the current request so post-`rewrite` re-checks never double-charge the
/// same bucket. Uses an inline `u64` bitmask for rule indices `0..64` (zero
/// heap allocations) and lazily allocates an overflow bitset only when a site
/// charges a rule at index `>= 64`.
#[derive(Default)]
struct ChargedRules {
    low: u64,
    extra: Option<Box<[u64]>>,
}

impl ChargedRules {
    #[inline]
    fn contains(&self, rule_index: usize) -> bool {
        if rule_index < 64 {
            (self.low & (1u64 << rule_index)) != 0
        } else {
            let word_idx = (rule_index - 64) / 64;
            let bit = 1u64 << (rule_index & 63);
            self.extra
                .as_deref()
                .and_then(|words| words.get(word_idx))
                .is_some_and(|word| (*word & bit) != 0)
        }
    }

    #[inline]
    fn insert(&mut self, rule_index: usize, total_rules: usize) {
        if rule_index < 64 {
            self.low |= 1u64 << rule_index;
        } else {
            self.insert_extra(rule_index, total_rules);
        }
    }

    #[cold]
    fn insert_extra(&mut self, rule_index: usize, total_rules: usize) {
        let word_idx = (rule_index - 64) / 64;
        let bit = 1u64 << (rule_index & 63);
        let needed_words = total_rules
            .saturating_sub(64)
            .div_ceil(64)
            .max(word_idx + 1);
        let words = match self.extra.as_mut() {
            Some(existing) if word_idx < existing.len() => existing,
            Some(existing) => {
                let mut grown = vec![0u64; needed_words];
                grown[..existing.len()].copy_from_slice(existing);
                *existing = grown.into_boxed_slice();
                existing
            }
            None => self
                .extra
                .insert(vec![0u64; needed_words].into_boxed_slice()),
        };
        if let Some(word) = words.get_mut(word_idx) {
            *word |= bit;
        }
    }
}

/// Evaluates the site's `rateLimit` rules in file order (first match wins).
/// Rules already recorded in `charged_rules` are skipped so post-rewrite
/// re-checks never double-charge the same bucket. Returns `Err(retry_after_secs)`
/// when the visitor has exceeded the matching rule.
fn check_rate_limit<D: Downstream>(
    runtime: &Runtime,
    site_index: usize,
    site: &caph_config::Site,
    route_path: &[u8],
    client: &D,
    trusted: bool,
    charged_rules: &mut ChargedRules,
) -> Result<(), u64> {
    let Some((rule_index, (_, limiter))) = site
        .rate_limits
        .iter()
        .zip(runtime.rate_limits(site_index))
        .enumerate()
        .find(|(_, (rule, _))| rule.paths.matches(route_path))
    else {
        return Ok(());
    };
    if charged_rules.contains(rule_index) {
        return Ok(());
    }
    let visitor = ratelimit::resolve_visitor(
        client.info().peer,
        trusted,
        &runtime.config.global,
        client.head().headers(),
    );
    match limiter.check(visitor) {
        ratelimit::Decision::Allow => {
            charged_rules.insert(rule_index, site.rate_limits.len());
            Ok(())
        }
        ratelimit::Decision::Deny { retry_after_secs } => Err(retry_after_secs),
    }
}

/// Answers a rate-limited request with RFC 6585 section 4 `429 Too Many
/// Requests` and RFC 9110 section 10.2.3 `Retry-After` (delta-seconds >= 1).
/// Never records a `Blame::Ours` anomaly: hitting a rate limit is expected
/// peer behavior. Boxed at the call site so this cold path does not grow
/// `serve_request`.
#[cold]
#[inline(never)]
async fn reject_rate_limited<D: Downstream>(
    client: &mut D,
    site_headers: &[caph_config::HeaderOp],
    req: &RequestBuf,
    scheme: &'static str,
    keep_alive: bool,
    retry_after_secs: u64,
    idle: Duration,
) -> io::Result<Outcome> {
    let mut retry_buf = [0u8; 20];
    let retry_after = ratelimit::format_u64(retry_after_secs.max(1), &mut retry_buf);
    let headers = [(&b"Retry-After"[..], retry_after)];
    let local = Local {
        headers: &headers,
        ..Local::error(429, None)
    };
    let vars = req.vars(scheme);
    respond_local(client, &local, site_headers, &vars, keep_alive, idle).await
}

/// Sends a response we generate, first draining a small request body so the
/// connection can carry the next request.
async fn respond_local<D: Downstream>(
    client: &mut D,
    local: &Local<'_>,
    rules: &[caph_config::HeaderOp],
    vars: &RequestVars<'_>,
    keep_alive: bool,
    idle: Duration,
) -> io::Result<Outcome> {
    let keep_alive = keep_alive && client.discard_body().await;
    let bytes_out = local::send_with_timeout(client, local, rules, vars, keep_alive, idle).await?;
    Ok(Outcome {
        status: local.status,
        bytes_out,
        keep_alive,
        upstream: None,
    })
}

fn with_access_record<D: Downstream, R>(
    client: &D,
    runtime: &Runtime,
    outcome: &Outcome,
    started: Instant,
    f: impl FnOnce(&caph_obs::log::Access<'_>) -> R,
) -> R {
    let abs_authority =
        with_parsed_target(client.head().target(), |t| t.authority.map(str::to_owned))
            .ok()
            .flatten();
    let host = abs_authority
        .as_deref()
        .map(str::as_bytes)
        .or_else(|| client.head().host())
        .map(host_without_port)
        .unwrap_or_default();
    let site = runtime
        .config
        .listener(client.info().port)
        .and_then(|l| l.hosts.lookup(&host))
        .map_or("", |i| runtime.config.sites[i].name.as_str());
    let text = |name: &[u8]| {
        client
            .head()
            .header(name)
            .and_then(|v| std::str::from_utf8(v).ok())
    };
    let target = String::from_utf8_lossy(client.head().target());
    let path = caph_obs::log::redact_query(&target);
    let record = caph_obs::log::Access {
        remote: &client.info().remote,
        method: client.head().method(),
        host: &host,
        path: &path,
        protocol: client.protocol().as_str(),
        user_agent: text(b"user-agent"),
        referer: text(b"referer").and_then(caph_obs::log::referer_origin),
        status: outcome.status,
        bytes_out: outcome.bytes_out,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        site,
        upstream: outcome.upstream.as_deref(),
    };
    f(&record)
}

/// Writes one access-log line for a finished request.
#[cold]
#[inline(never)]
pub fn log_access<D: Downstream>(
    client: &D,
    runtime: &Runtime,
    outcome: &Outcome,
    started: Instant,
) {
    if !runtime.config.global.access_log || !caph_obs::log::access_enabled() {
        return;
    }
    with_access_record(client, runtime, outcome, started, caph_obs::log::access);
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        pin::Pin,
        sync::{Arc, atomic::Ordering},
        task::{Context, Poll},
        time::Duration,
    };

    use caph_http::io::ReadReady;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{
        ChargedRules, ConnGuard, ROUTING_BUF_MAX_CAP, RequestBuf, SHUTDOWN_TIMEOUT, STEADY_GAP,
        accept_loop, plain_burst_window, quiet_window, serve_connection,
        serve_connection_with_shutdown, until_set,
    };
    use crate::{conn::Stream, runtime::Shared};
    use caph_http::uri::parse_target_ref;

    fn test_shared() -> Arc<Shared> {
        let config = caph_config::load_str(
            "Caphfile",
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
            &|_| None,
        )
        .unwrap();
        Shared::new(config).unwrap()
    }

    #[test]
    fn a_steady_rhythm_stays_active_and_a_slow_one_parks_at_once() {
        let base = plain_burst_window();
        let ms = Duration::from_millis;
        assert_eq!(quiet_window(None), base, "no rhythm yet: a new connection");
        assert_eq!(quiet_window(Some(ms(0))), base, "a pipelined head");
        assert_eq!(
            quiet_window(Some(ms(1))),
            base,
            "never shorter than the base"
        );
        assert_eq!(
            quiet_window(Some(ms(17))),
            ms(51),
            "three times the pause just seen"
        );
        assert_eq!(quiet_window(Some(STEADY_GAP)), STEADY_GAP * 3);
        assert_eq!(
            quiet_window(Some(STEADY_GAP + ms(1))),
            Duration::ZERO,
            "slower rhythms park at once"
        );
    }

    struct PanickingStream;
    impl ReadReady for PanickingStream {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncRead for PanickingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            panic!("simulated h1 task unwind");
        }
    }
    impl AsyncWrite for PanickingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Stream for PanickingStream {}

    #[test]
    fn h1_connection_count_decrements_on_task_unwind() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let peer = "127.0.0.1:4321".parse().unwrap();
            let handle = tokio::spawn(serve_connection(
                Arc::clone(&shared),
                PanickingStream,
                peer,
                8080,
                false,
                None,
            ));
            let err = handle.await.unwrap_err();
            assert!(err.is_panic());
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                0,
                "ConnGuard must decrement connections on unwind"
            );
        });
    }

    /// Serves optional incoming bytes then EOF, while stalling writes and
    /// shutdown forever (simulating a zero TCP receive window).
    struct StalledWriteStream {
        incoming: &'static [u8],
    }
    impl ReadReady for StalledWriteStream {
        fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncRead for StalledWriteStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.incoming.is_empty() {
                let n = self.incoming.len().min(buf.remaining());
                buf.put_slice(&self.incoming[..n]);
                self.incoming = &self.incoming[n..];
            }
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for StalledWriteStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl Stream for StalledWriteStream {}

    #[test]
    fn stalled_shutdown_and_reject_writes_are_bounded() {
        assert_eq!(SHUTDOWN_TIMEOUT, Duration::from_secs(5));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let peer = "127.0.0.1:4321".parse().unwrap();
            let bound = Duration::from_millis(80);

            // Immediate EOF -> bounded shutdown().
            let t0 = std::time::Instant::now();
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                StalledWriteStream { incoming: b"" },
                peer,
                8080,
                8080,
                true,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                bound,
            )
            .await;
            assert!(
                t0.elapsed() >= Duration::from_millis(70) && t0.elapsed() < Duration::from_secs(1),
                "expected ~80 ms shutdown timeout, got {:?}",
                t0.elapsed()
            );
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);

            // Malformed request -> bounded reject(400) + bounded shutdown().
            let t1 = std::time::Instant::now();
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                StalledWriteStream {
                    incoming: b"BAD REQUEST\r\n\r\n",
                },
                peer,
                8080,
                8080,
                true,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                bound,
            )
            .await;
            assert!(
                t1.elapsed() >= Duration::from_millis(140) && t1.elapsed() < Duration::from_secs(1),
                "expected ~160 ms reject + shutdown timeout, got {:?}",
                t1.elapsed()
            );
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
        });
    }

    #[test]
    fn until_set_returns_when_sender_drops() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            drop(tx);
            tokio::time::timeout(Duration::from_millis(100), until_set(&mut rx))
                .await
                .expect("until_set must return cleanly when sender drops");
        });
    }

    #[test]
    fn accept_loop_counts_connection_during_tls_handshake_and_releases_on_close() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let accept = tokio::spawn(accept_loop(
                Arc::clone(&shared),
                listener,
                8443,
                true,
                stopped,
            ));
            // Connect without sending a ClientHello: handshake stays in flight.
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            for _ in 0..50 {
                if shared.connections.load(Ordering::Relaxed) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                1,
                "connection must be counted before TLS handshake completes"
            );
            drop(client);
            for _ in 0..50 {
                if shared.connections.load(Ordering::Relaxed) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
            // Dropping `stop` exits `accept_loop` via `until_set`.
            drop(stop);
            tokio::time::timeout(Duration::from_secs(1), accept)
                .await
                .expect("accept_loop exits when stop sender drops")
                .unwrap();
        });
    }

    #[test]
    fn request_buf_packs_targets_preserves_rewrite_queries_and_reuses_pool() {
        let canonical = parse_target_ref(b"/api/v1/items?a=b").unwrap();
        assert!(canonical.is_canonical());
        let mut req =
            RequestBuf::from_request(b"Example.COM:8080", "example.com", "127.0.0.1", &canonical);
        assert_eq!(req.host_header(), b"Example.COM:8080");
        assert_eq!(req.host(), "example.com");
        assert_eq!(req.remote(), "127.0.0.1");
        assert_eq!(req.path(), b"/api/v1/items");
        assert_eq!(req.route_path(), b"/api/v1/items");
        assert_eq!(req.encoded(), "/api/v1/items");
        assert_eq!(req.query(), Some("a=b"));
        assert_eq!(req.forward_target(), "/api/v1/items?a=b");

        // Rewrite without query preserves the original query string.
        let rewritten = parse_target_ref(b"/v2/items").unwrap();
        req.set_target(&rewritten, true);
        assert_eq!(req.path(), b"/v2/items");
        assert_eq!(req.route_path(), b"/v2/items");
        assert_eq!(req.encoded(), "/v2/items");
        assert_eq!(req.query(), Some("a=b"));
        assert_eq!(req.forward_target(), "/v2/items?a=b");

        // Rewrite with its own query replaces the old query string.
        let rewritten_q = parse_target_ref(b"/v3/items?x=1").unwrap();
        req.set_target(&rewritten_q, true);
        assert_eq!(req.encoded(), "/v3/items");
        assert_eq!(req.query(), Some("x=1"));
        assert_eq!(req.forward_target(), "/v3/items?x=1");

        // Non-canonical target with path params and non-UTF-8 decoded bytes.
        let complex = parse_target_ref(b"/admin;jsessionid=1/%FF?k=v").unwrap();
        assert!(!complex.is_canonical());
        req.set_target(&complex, false);
        assert_eq!(req.path(), b"/admin;jsessionid=1/\xff");
        assert_eq!(req.route_path(), b"/admin/\xff");
        assert_eq!(req.encoded(), "/admin;jsessionid=1/%FF");
        assert_eq!(req.query(), Some("k=v"));
        assert_eq!(req.forward_target(), "/admin;jsessionid=1/%FF?k=v");

        // Empty query preserved across rewrite.
        let empty_q = parse_target_ref(b"/old?").unwrap();
        req.set_target(&empty_q, false);
        assert_eq!(req.query(), Some(""));
        assert_eq!(req.forward_target(), "/old?");
        let new_no_q = parse_target_ref(b"/new").unwrap();
        req.set_target(&new_no_q, true);
        assert_eq!(req.query(), Some(""));
        assert_eq!(req.forward_target(), "/new?");

        // Dropping returns a normal-sized buffer to the thread-local pool.
        let ptr = req.data.as_ptr();
        drop(req);
        let root = parse_target_ref(b"/").unwrap();
        let reused = RequestBuf::from_request(b"localhost", "localhost", "::1", &root);
        assert_eq!(reused.data.as_ptr(), ptr, "pooled routing buffer reused");
        assert_eq!(reused.query(), None);
        assert_eq!(reused.forward_target(), "/");
        drop(reused);

        // Oversized routing buffers are freed instead of cached in the pool.
        let big_path = format!("/{}", "a".repeat(ROUTING_BUF_MAX_CAP + 128));
        let big = parse_target_ref(big_path.as_bytes()).unwrap();
        let big_req = RequestBuf::from_request(b"localhost", "localhost", "127.0.0.1", &big);
        assert!(big_req.data.capacity() > ROUTING_BUF_MAX_CAP);
        drop(big_req);
        let small = RequestBuf::from_request(b"localhost", "localhost", "127.0.0.1", &root);
        assert!(small.data.capacity() <= ROUTING_BUF_MAX_CAP);
    }

    #[test]
    fn chained_query_preserving_rewrites_relocate_in_place_and_stay_poolable() {
        let query = format!("q={}", "0123456789abcdef".repeat(12)); // 194 B
        let initial_path = format!("/initial/{}", "a".repeat(200)); // 209 B (~404 B total)
        let initial_raw = format!("{initial_path}?{query}");
        let initial = parse_target_ref(initial_raw.as_bytes()).unwrap();
        let mut req =
            RequestBuf::from_request(b"example.com", "example.com", "127.0.0.1", &initial);
        assert!(req.data.capacity() <= ROUTING_BUF_MAX_CAP);

        // Chain shorter, slightly longer (overlapping shift right), much longer,
        // same-length, and non-canonical rewrites without replacing the query.
        let steps = [
            format!("/s/{}", "b".repeat(40)),
            format!("/overlap/{}", "c".repeat(60)),
            format!("/longer/{}", "d".repeat(210)),
            format!("/same00/{}", "e".repeat(210)),
            format!("/admin;p=1/{}", "f".repeat(120)),
            format!("/final/{}", "g".repeat(190)),
        ];
        for step in &steps {
            let parsed = parse_target_ref(step.as_bytes()).unwrap();
            req.set_target(&parsed, true);
            assert_eq!(req.encoded(), parsed.encoded_path());
            assert_eq!(req.path(), parsed.path());
            assert_eq!(req.route_path(), parsed.route_path());
            assert_eq!(req.query(), Some(query.as_str()));
            assert_eq!(
                req.forward_target(),
                format!("{}?{query}", parsed.encoded_path())
            );
            assert!(
                req.data.capacity() <= ROUTING_BUF_MAX_CAP,
                "chained rewrite grew capacity to {} > {ROUTING_BUF_MAX_CAP}",
                req.data.capacity()
            );
        }

        // Buffer stayed within ROUTING_BUF_MAX_CAP and returns to the pool.
        let ptr = req.data.as_ptr();
        drop(req);
        let root = parse_target_ref(b"/").unwrap();
        let reused = RequestBuf::from_request(b"example.com", "example.com", "127.0.0.1", &root);
        assert_eq!(
            reused.data.as_ptr(),
            ptr,
            "rewritten buffer must remain poolable"
        );
    }

    #[test]
    fn charged_rules_inline_below_64_and_exact_overflow_at_and_above_64() {
        let mut charged = ChargedRules::default();
        for idx in [0usize, 1, 31, 63] {
            assert!(!charged.contains(idx));
            charged.insert(idx, 64);
            assert!(charged.contains(idx));
        }
        assert!(
            charged.extra.is_none(),
            "indices below 64 must never allocate overflow storage"
        );
        assert!(!charged.contains(2));
        assert!(!charged.contains(64));
        assert!(!charged.contains(128));

        // Charging indices >= 64 allocates lazily and tracks every bit exactly.
        for idx in [64usize, 65, 127, 128, 191, 192] {
            assert!(!charged.contains(idx));
            charged.insert(idx, 200);
            assert!(charged.contains(idx));
        }
        assert!(charged.extra.is_some());
        for untouched in [62usize, 66, 126, 129, 190, 193, 255] {
            assert!(!charged.contains(untouched));
        }
        // Earlier inline bits stay intact alongside overflow words.
        for idx in [0usize, 1, 31, 63, 64, 65, 127, 128, 191, 192] {
            assert!(charged.contains(idx));
        }
    }

    #[test]
    fn canonical_static_path_is_strict_subset_of_canonical_uri() {
        let cases: &[(&[u8], bool)] = &[
            (b"/", true),
            (b"/index.html", true),
            (b"/assets/app.v1.2.js", true),
            (b"/docs/", true),
            (b"/a/b..", true),
            (b"/v1.2/users:list/@me~-_!$&'()*+,=", true),
            // Must reject queries, percent-encoding, dot-segments, hidden files,
            // ACME challenge paths, double slashes, parameters, backslashes, controls.
            (b"/?a=1", false),
            (b"/app.js?v=1", false),
            (b"/app.js#", false),
            (b"/.", false),
            (b"/..", false),
            (b"/a/../b", false),
            (b"/a/./b", false),
            (b"/.env", false),
            (b"/.well-known/acme-challenge/tok", false),
            (b"/a//b", false),
            (b"//", false),
            (b"/a%20b", false),
            (b"/a%2e", false),
            (b"/a;p=1", false),
            (b"/a\\b", false),
            (b"/a b", false),
            (b"/a\x00b", false),
            (b"*", false),
            (b"http://app.test/a", false),
            (b"", false),
        ];
        for &(raw, expected) in cases {
            let got = super::canonical_static_path(raw);
            assert_eq!(
                got.is_some(),
                expected,
                "canonical_static_path mismatch for {:?}",
                String::from_utf8_lossy(raw)
            );
            if let Some(path) = got {
                assert_eq!(path, raw);
                let parsed = parse_target_ref(raw).expect("accepted path must parse");
                assert!(parsed.is_canonical());
                assert_eq!(parsed.path(), raw);
                assert_eq!(parsed.route_path(), raw);
                assert!(parsed.query().is_none());
            }
        }
    }

    #[test]
    fn h1_static_fast_path_matches_slow_path_and_proves_execution() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir()
                .join(format!("caph-server-h1-fast-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("app.js"), b"console.log('fast');").unwrap();
            std::fs::write(dir.join("app.js.br"), b"BROTLI_FAST_BYTES").unwrap();

            let cfg = format!(
                "{{\n  access_log off\n}}\n\
                 http://app.test:8080 {{\n  \
                   header X-Static yes\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let shared = Shared::new(caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap())
                .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_shared = Arc::clone(&shared);
            let server_task = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_connection(server_shared, stream, peer, 8080, false, None).await;
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut buf = Vec::new();
            async fn read_resp(
                head_only: bool,
                client: &mut tokio::net::TcpStream,
                buf: &mut Vec<u8>,
            ) -> (Vec<u8>, ResponseHead, Vec<u8>) {
                let split = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = read_buf(client, buf).await.unwrap();
                    assert!(n > 0);
                };
                let raw_head = buf[..split].to_vec();
                let mut parsed = ResponseHead::new();
                parsed.parse(&raw_head, &Limits::default()).unwrap();
                let cl = if head_only || parsed.status() == 304 {
                    0
                } else {
                    parsed.content_length().unwrap_or(0) as usize
                };
                while buf.len() < split + cl {
                    let n = read_buf(client, buf).await.unwrap();
                    assert!(n > 0);
                }
                let body = buf[split..split + cl].to_vec();
                buf.drain(..split + cl);
                (raw_head, parsed, body)
            }

            let req = b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br, gzip\r\n\r\n";

            // 1. Cold request takes slow path (`Date:` capitalized).
            write_all(&mut client, req).await.unwrap();
            let (raw1, head1, body1) = read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw1.windows(6).any(|w| w == b"Date: "),
                "cold request must take slow path: {}",
                String::from_utf8_lossy(&raw1)
            );
            assert_eq!(head1.status(), 200);
            assert_eq!(body1, b"BROTLI_FAST_BYTES");

            // 2. Warm request takes H1 fast path (`date:` lowercase from `http_date_header_line`).
            write_all(&mut client, req).await.unwrap();
            let (raw2, head2, body2) = read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw2.windows(6).any(|w| w == b"date: "),
                "warm request must hit H1 fast path: {}",
                String::from_utf8_lossy(&raw2)
            );
            assert_eq!(head2.status(), 200);
            assert_eq!(body2, body1);
            for hdr in [
                &b"content-type"[..],
                b"content-encoding",
                b"content-length",
                b"etag",
                b"last-modified",
                b"vary",
                b"x-static",
            ] {
                assert_eq!(
                    head2.header(hdr),
                    head1.header(hdr),
                    "header parity mismatch for {}",
                    String::from_utf8_lossy(hdr)
                );
            }

            // 3. Warm HEAD hits fast path with matching Content-Length and zero body.
            write_all(
                &mut client,
                b"HEAD /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw3, head3, body3) = read_resp(true, &mut client, &mut buf).await;
            assert!(raw3.windows(6).any(|w| w == b"date: "));
            assert_eq!(head3.status(), 200);
            assert_eq!(head3.content_length(), Some(body1.len() as u64));
            assert!(body3.is_empty());

            // 4. Non-canonical path bails cleanly to slow path (`Date:`).
            write_all(
                &mut client,
                b"GET /sub/../app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw4, head4, body4) = read_resp(false, &mut client, &mut buf).await;
            assert!(raw4.windows(6).any(|w| w == b"Date: "));
            assert_eq!(head4.status(), 200);
            assert_eq!(body4, body1);

            // 5. Multi-range Range header stays on the zero-alloc H1 static fast
            //    path (`date:` lowercase) and returns `200 OK` full body, while
            //    single-range bails cleanly to slow path (`Date:`) for `206`.
            write_all(
                &mut client,
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-0,0-1,0-2\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw_multi, head_multi, body_multi) = read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw_multi.windows(6).any(|w| w == b"date: "),
                "multi-range must stay on zero-alloc H1 static fast path: {}",
                String::from_utf8_lossy(&raw_multi)
            );
            assert_eq!(head_multi.status(), 200);
            assert_eq!(body_multi, body1);

            write_all(
                &mut client,
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nRange: bytes=0-3\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw_single, head_single, body_single) =
                read_resp(false, &mut client, &mut buf).await;
            assert!(
                raw_single.windows(6).any(|w| w == b"Date: "),
                "single-range must bail to slow path for 206: {}",
                String::from_utf8_lossy(&raw_single)
            );
            assert_eq!(head_single.status(), 206);
            assert_eq!(
                head_single.header(b"content-range"),
                Some(&b"bytes 0-3/20"[..])
            );
            assert_eq!(body_single, b"cons");

            // 6. Connection: close on warm hit still uses fast path and closes cleanly.
            write_all(
                &mut client,
                b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let (raw5, head5, body5) = read_resp(false, &mut client, &mut buf).await;
            assert!(raw5.windows(6).any(|w| w == b"date: "));
            assert_eq!(head5.header(b"connection"), Some(&b"close"[..]));
            assert_eq!(body5, body1);
            assert_eq!(read_buf(&mut client, &mut buf).await.unwrap(), 0);

            server_task.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn congested_quiet_window_smooths_steady_gap_cliff_and_parks_truly_idle() {
        use super::{CONGESTED_ACTIVE_CONNS, CONGESTED_MAX_GAP, quiet_window_for_load};
        let base = plain_burst_window();
        let ms = Duration::from_millis;

        // Below congestion threshold: exact low-load behavior.
        assert_eq!(
            quiet_window_for_load(Some(STEADY_GAP + ms(1)), CONGESTED_ACTIVE_CONNS - 1),
            Duration::ZERO
        );

        // At/above congestion threshold: continuous across STEADY_GAP (1.0s).
        let at_1s = quiet_window_for_load(Some(STEADY_GAP), CONGESTED_ACTIVE_CONNS);
        let past_1s = quiet_window_for_load(Some(STEADY_GAP + ms(1)), CONGESTED_ACTIVE_CONNS);
        assert_eq!(at_1s, Duration::from_secs(3));
        assert_eq!(past_1s, Duration::from_millis(2999));

        // Monotonic taper across 1s..4s, floored at `base`, then ZERO at >= 4s.
        let at_1500 = quiet_window_for_load(Some(ms(1500)), CONGESTED_ACTIVE_CONNS);
        let at_2500 = quiet_window_for_load(Some(ms(2500)), CONGESTED_ACTIVE_CONNS);
        let at_3995 = quiet_window_for_load(Some(ms(3995)), CONGESTED_ACTIVE_CONNS);
        assert_eq!(at_1500, ms(2500));
        assert_eq!(at_2500, ms(1500));
        assert_eq!(at_3995, base);
        assert_eq!(
            quiet_window_for_load(Some(CONGESTED_MAX_GAP), CONGESTED_ACTIVE_CONNS),
            Duration::ZERO
        );
        assert_eq!(
            quiet_window_for_load(Some(CONGESTED_MAX_GAP + ms(500)), CONGESTED_ACTIVE_CONNS),
            Duration::ZERO
        );
    }

    #[test]
    fn parse_target_slow_scratch_matches_caph_http_uri_exhaustively_and_reuses_memory() {
        use super::{LARGE_ROUTING_SLOT, TARGET_SCRATCH, with_parsed_target};

        let percent_bomb = format!("/{}", "%41".repeat(2000));
        let cases: Vec<&[u8]> = vec![
            b"/",
            b"/?",
            b"/a/b",
            b"/a/b/",
            b"/a/b?k=v",
            b"/api/v1/items?a=b&c=%2F&d=[1]?e",
            b"/a/b..",
            b"/a/b/../c/./d",
            b"/a//b///c",
            b"/a/b/..",
            b"/a/.",
            b"/caf%C3%A9/%41%20b",
            b"/100%2525",
            b"/a%3Bb%3Dc%2Bd%40e",
            b"/a;b=c",
            b"/%7Euser/%2D%5F",
            b"/admin;jsessionid=1/secret;v=2",
            b"/admin;jsessionid=1/%FF?k=v",
            b"/public%3Bfoo",
            b"/public%3B/secret",
            b"/a%3Bb;p=1",
            b"/api/%2e%2e/admin",
            b"/api/.%2E/x",
            b"/search?next=a%3Fb%23c",
            b"http://Example.COM:8080/x/../y?z",
            b"https://example.com",
            b"*",
            b"example.com:443",
            percent_bomb.as_bytes(),
            // Error cases (must all fail closed identically).
            b"",
            b"/..",
            b"/a/../../etc/passwd",
            b"/%2e%2e/%2e%2e/etc/passwd",
            b"/a%2Fb",
            b"/a%5Cb",
            b"/a%00b",
            b"/a%0Ab",
            b"/a\\b",
            b"/a\"b",
            b"/a%zzb",
            b"/a%4",
            b"/account%3F.css",
            b"/account%23.css",
            b"/public/..;/admin",
            b"/a/.;x/b",
            b"/public/%2e%2e;/admin",
            b"/public/..%3B/admin",
            b"/admin/;x/secret",
            b"/a?b#frag",
            b"http://user@example.com/",
            b"http:///path",
            b"http://example.com:80.evil.com/",
            b"http://[example.com].evil.com/",
            b"http://example.com#frag",
            b"http://example.com:99999/",
            b"http://[]/",
            b"example.com:evil",
            b"relative/path",
        ];

        for raw in cases {
            let reference = parse_target_ref(raw);
            let scratch_res = with_parsed_target(raw, |view| {
                (
                    view.form,
                    view.path.to_vec(),
                    view.route_path.to_vec(),
                    view.encoded_path.to_owned(),
                    view.query.map(str::to_owned),
                    view.authority.map(str::to_owned),
                )
            });
            match (reference, scratch_res) {
                (Ok(ref_t), Ok((form, path, route_path, encoded_path, query, authority))) => {
                    assert_eq!(form, ref_t.form(), "form mismatch for {raw:?}");
                    assert_eq!(path, ref_t.path(), "path mismatch for {raw:?}");
                    assert_eq!(
                        route_path,
                        ref_t.route_path(),
                        "route_path mismatch for {raw:?}"
                    );
                    assert_eq!(
                        encoded_path,
                        ref_t.encoded_path(),
                        "encoded_path mismatch for {raw:?}"
                    );
                    assert_eq!(
                        query.as_deref(),
                        ref_t.query(),
                        "query mismatch for {raw:?}"
                    );
                    assert_eq!(
                        authority.as_deref(),
                        ref_t.authority(),
                        "authority mismatch for {raw:?}"
                    );
                }
                (Err(_), Err(())) => {}
                (ref_r, scr_r) => {
                    panic!(
                        "Ok/Err mismatch for {:?}: reference={:?}, scratch={:?}",
                        String::from_utf8_lossy(raw),
                        ref_r,
                        scr_r
                    );
                }
            }
        }

        // Verify scratch & large routing slot reuse across repeated percent-bomb parses.
        let req1 = with_parsed_target(percent_bomb.as_bytes(), |v| {
            RequestBuf::from_view(b"127.0.0.1", "127.0.0.1", "127.0.0.1", &v)
        })
        .unwrap();
        let req_ptr = req1.data.as_ptr();
        let (dec_ptr, norm_ptr, enc_ptr) = TARGET_SCRATCH.with(|s| {
            let s = s.borrow();
            (
                s.dec_bytes.as_ptr(),
                s.norm_bytes.as_ptr(),
                s.encoded_path.as_ptr(),
            )
        });
        drop(req1);
        assert!(LARGE_ROUTING_SLOT.with(|s| s.borrow().is_some()));

        for _ in 0..8 {
            let req = with_parsed_target(percent_bomb.as_bytes(), |v| {
                RequestBuf::from_view(b"127.0.0.1", "127.0.0.1", "127.0.0.1", &v)
            })
            .unwrap();
            assert_eq!(
                req.data.as_ptr(),
                req_ptr,
                "large routing buffer must be reused without reallocation"
            );
            assert_eq!(req.encoded().len(), 2001);
            let (d2, n2, e2) = TARGET_SCRATCH.with(|s| {
                let s = s.borrow();
                (
                    s.dec_bytes.as_ptr(),
                    s.norm_bytes.as_ptr(),
                    s.encoded_path.as_ptr(),
                )
            });
            assert_eq!((d2, n2, e2), (dec_ptr, norm_ptr, enc_ptr));
        }
    }

    #[test]
    fn last_fast_host_caches_per_generation_and_invalidates_on_change() {
        use super::LastFastHost;
        let mut cache = LastFastHost::empty();
        assert_eq!(cache.lookup(1, b"app.test"), None);
        cache.record(1, b"app.test", 3);
        assert_eq!(cache.lookup(1, b"app.test"), Some(3));
        assert_eq!(cache.lookup(1, b"other.test"), None);
        assert_eq!(cache.lookup(2, b"app.test"), None);
        // Oversized hosts (> 64 B) are ignored without clobbering existing entry.
        let long = vec![b'a'; 80];
        cache.record(2, &long, 9);
        assert_eq!(cache.lookup(2, &long), None);
    }

    #[test]
    fn serve_plain_and_serve_request_futures_stay_compact() {
        type ServePlainFn<F> = fn(
            Arc<Shared>,
            tokio::net::TcpStream,
            std::net::SocketAddr,
            u16,
            u16,
            crate::admission::Admitted,
            ConnGuard,
            Option<super::Resumed>,
        ) -> F;
        fn plain_size<F: std::future::Future>(_: ServePlainFn<F>) -> usize {
            std::mem::size_of::<F>()
        }
        fn req_size<'a, D: crate::downstream::Downstream, F: std::future::Future>(
            _: fn(&'a Shared, &'a crate::runtime::Runtime, &'a mut D) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }
        let plain_bytes = plain_size(super::serve_plain);
        let req_bytes = req_size::<crate::conn::Client<tokio::net::TcpStream>, _>(
            super::serve_request::<crate::conn::Client<tokio::net::TcpStream>>,
        );
        eprintln!("future sizes: serve_plain={plain_bytes} B, serve_request={req_bytes} B");
        assert!(
            plain_bytes <= 1024,
            "serve_plain future bloated: {plain_bytes} B (expected <= 1024 B)"
        );
        assert!(
            req_bytes <= 2048,
            "serve_request future bloated: {req_bytes} B (expected <= 2048 B)"
        );
    }

    #[test]
    fn buffered_post_module_matches_split_and_chunked_byte_for_byte_with_pipelining() {
        use std::io::Write as _;

        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::{
            net::{TcpListener, TcpStream},
            sync::watch,
        };

        use crate::module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse};

        struct EchoPostModule;
        impl Module for EchoPostModule {
            fn accepts_body(&self) -> bool {
                true
            }
            fn max_body_bytes(&self) -> usize {
                4096
            }
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.push_header(b"X-Echo-Len", req.body.len().to_string().as_bytes());
                let _ = write!(
                    resp.body_mut(),
                    "{}:{}:",
                    String::from_utf8_lossy(req.method),
                    String::from_utf8_lossy(req.path)
                );
                resp.body_mut().extend_from_slice(req.body);
            }
        }

        async fn read_one_h1(
            stream: &mut TcpStream,
            buf: &mut Vec<u8>,
        ) -> (u16, Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>) {
            let mut head = ResponseHead::new();
            let consumed = loop {
                if let Some(n) = head.parse(buf, &Limits::default()).unwrap() {
                    break n;
                }
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                    .await
                    .expect("head timeout")
                    .unwrap();
                assert!(n > 0, "unexpected EOF while reading response head");
            };
            buf.drain(..consumed);
            let status = head.status();
            let cl = head
                .header(b"content-length")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < cl {
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                    .await
                    .expect("body timeout")
                    .unwrap();
                assert!(n > 0, "unexpected EOF while reading body");
            }
            let body: Vec<u8> = buf.drain(..cl).collect();
            let headers: Vec<(Vec<u8>, Vec<u8>)> = head
                .headers()
                .filter(|(k, _)| !k.eq_ignore_ascii_case(b"date"))
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_vec()))
                .collect();
            (status, headers, body)
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register("echo_post", Arc::new(EchoPostModule));
            let config = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n}\nhttp://localhost:8080 {\n  header X-Site ok\n  module /echo echo_post\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(config, reg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = watch::channel(false);
            let server = tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));

            let mut conn = TcpStream::connect(addr).await.unwrap();
            let mut buf = Vec::new();
            let payload = b"baseline11-payload-0123456789-abcdefghijkl";

            // 1. Synchronous already-buffered Content-Length POST (head + body in one write).
            let req_sync = format!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                std::str::from_utf8(payload).unwrap()
            );
            write_all(&mut conn, req_sync.as_bytes()).await.unwrap();
            let (st_sync, hdr_sync, body_sync) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!(st_sync, 200);
            assert_eq!(
                body_sync,
                format!("POST:/echo:{}", std::str::from_utf8(payload).unwrap()).as_bytes()
            );

            // 2. Split TCP POST on the SAME keep-alive socket (head first, then body in 2 pieces).
            let head_only = format!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            write_all(&mut conn, head_only.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            write_all(&mut conn, &payload[..17]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            write_all(&mut conn, &payload[17..]).await.unwrap();
            let (st_split, hdr_split, body_split) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!((st_split, hdr_split, body_split), (st_sync, hdr_sync.clone(), body_sync.clone()));

            // 3. Chunked POST on the SAME keep-alive socket.
            let chunked = format!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                17,
                std::str::from_utf8(&payload[..17]).unwrap(),
                payload.len() - 17,
                std::str::from_utf8(&payload[17..]).unwrap(),
            );
            write_all(&mut conn, chunked.as_bytes()).await.unwrap();
            let (st_chunk, hdr_chunk, body_chunk) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!((st_chunk, hdr_chunk, body_chunk), (st_sync, hdr_sync, body_sync));

            // 4. Pipelined burst in ONE single write: POST + POST + GET on the same TCP socket.
            let pipeline = concat!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nfirst-body!",
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\n\r\nsecond-body?",
                "GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            write_all(&mut conn, pipeline.as_bytes()).await.unwrap();
            let (s1, _, b1) = read_one_h1(&mut conn, &mut buf).await;
            let (s2, _, b2) = read_one_h1(&mut conn, &mut buf).await;
            let (s3, _, b3) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!((s1, b1.as_slice()), (200, b"POST:/echo:first-body!".as_slice()));
            assert_eq!((s2, b2.as_slice()), (200, b"POST:/echo:second-body?".as_slice()));
            assert_eq!((s3, b3.as_slice()), (200, b"GET:/echo:".as_slice()));

            // 5. Expect: 100-continue still takes the async 100-continue path cleanly.
            write_all(
                &mut conn,
                b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            )
            .await
            .unwrap();
            let (st_100, _, _) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!(st_100, 100);
            write_all(&mut conn, b"later").await.unwrap();
            let (st_after, _, body_after) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!((st_after, body_after.as_slice()), (200, b"POST:/echo:later".as_slice()));

            // 6. Content-Length > max_body_bytes returns 413 and closes the connection.
            let huge = format!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\n{}",
                "z".repeat(5000)
            );
            write_all(&mut conn, huge.as_bytes()).await.unwrap();
            let (st_413, _, _) = read_one_h1(&mut conn, &mut buf).await;
            assert_eq!(st_413, 413);
            assert_eq!(read_buf(&mut conn, &mut buf).await.unwrap(), 0);

            let _ = stop.send(true);
            server.await.unwrap();
        });
    }

    #[test]
    fn websocket_tunnel_preserves_access_log_fields_and_releases_active_load() {
        use std::time::Instant;

        use caph_http::{
            h1::{Limits, RequestHead, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::{
            net::{TcpListener, TcpStream},
            sync::oneshot,
        };

        use super::{serve_request, with_access_record};
        use crate::{
            conn::Client,
            downstream::{ConnInfo, Downstream},
            websocket,
            workers::{Workers, active_conns},
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Mock WebSocket upstream: completes 101 handshake, echoes "ping" -> "pong",
            // then stays open until `close_rx` fires so we can inspect active load mid-tunnel.
            let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = up_listener.local_addr().unwrap();
            let (close_tx, close_rx) = oneshot::channel::<()>();
            let up_task = tokio::spawn(async move {
                let (mut up, _) = up_listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut req = RequestHead::new();
                let consumed = loop {
                    if let Some(n) = req.parse(&buf, &Limits::default()).unwrap() {
                        break n;
                    }
                    let n = read_buf(&mut up, &mut buf).await.unwrap();
                    assert!(n > 0);
                };
                buf.drain(..consumed);
                let key = req.header(b"sec-websocket-key").expect("ws key").to_vec();
                let accept = websocket::accept_for(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                write_all(&mut up, resp.as_bytes()).await.unwrap();
                while buf.len() < 4 {
                    let n = read_buf(&mut up, &mut buf).await.unwrap();
                    assert!(n > 0);
                }
                assert_eq!(&buf[..4], b"ping");
                write_all(&mut up, b"pong").await.unwrap();
                let _ = close_rx.await;
            });

            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log on\n}}\nhttp://ws.test:8080 {{\n  proxy {up_addr}\n}}\n"
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Workers::start(1).unwrap();
            let handle = workers.handles().next().unwrap().clone();

            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();
            let mut client_tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let (server_tcp, peer) = proxy_listener.accept().await.unwrap();
            let std_server_tcp = server_tcp.into_std().unwrap();
            std_server_tcp.set_nonblocking(true).unwrap();

            let (done_tx, done_rx) = oneshot::channel();
            let worker_shared = Arc::clone(&shared);
            handle.spawn(async move {
                let server_tcp = TcpStream::from_std(std_server_tcp).unwrap();
                let mut client = Client::new(server_tcp, ConnInfo::new(peer, 8080, false, None));

                // Grow RequestHead with an earlier oversized request so compact() must shrink it.
                let pad = "a".repeat(16 * 1024);
                let big = format!("GET /warm HTTP/1.1\r\nHost: ws.test\r\nX-Pad: {pad}\r\n\r\n");
                client
                    .head
                    .parse(big.as_bytes(), &Limits::default())
                    .unwrap();
                let big_cap = client.head.capacities().0;
                assert!(big_cap >= 16 * 1024);

                let timeouts = worker_shared.current().config.global.timeouts;
                assert!(matches!(
                    client.read_head(&timeouts, &Limits::default()).await,
                    crate::conn::HeadRead::Ready
                ));
                client.enter_active();
                let runtime = worker_shared.current();
                let started = Instant::now();
                let outcome = serve_request(&worker_shared, &runtime, &mut client)
                    .await
                    .unwrap();
                let after_cap = client.head().capacities().0;
                let fields = with_access_record(&client, &runtime, &outcome, started, |rec| {
                    (
                        rec.method.to_vec(),
                        rec.host.to_owned(),
                        rec.site.to_owned(),
                        rec.path.to_owned(),
                        rec.user_agent.map(str::to_owned),
                        rec.referer.map(str::to_owned),
                        rec.status,
                        rec.bytes_out,
                    )
                });
                let _ = done_tx.send((big_cap, after_cap, fields));
            });

            // Send WebSocket upgrade request with User-Agent, Referer, and query secret.
            let ws_req = concat!(
                "GET /ws/room?token=secret HTTP/1.1\r\n",
                "Host: ws.test\r\n",
                "User-Agent: CaphWS/2.0\r\n",
                "Referer: https://client.example/chat?private=1\r\n",
                "Connection: Upgrade\r\n",
                "Upgrade: websocket\r\n",
                "Sec-WebSocket-Version: 13\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "\r\n"
            );
            write_all(&mut client_tcp, ws_req.as_bytes()).await.unwrap();

            let mut reply = Vec::new();
            let split = loop {
                if let Some(pos) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = read_buf(&mut client_tcp, &mut reply).await.unwrap();
                assert!(n > 0);
            };
            let mut resp_head = ResponseHead::new();
            resp_head.parse(&reply[..split], &Limits::default()).unwrap();
            assert_eq!(resp_head.status(), 101);
            reply.drain(..split);

            write_all(&mut client_tcp, b"ping").await.unwrap();
            while reply.len() < 4 {
                let n = read_buf(&mut client_tcp, &mut reply).await.unwrap();
                assert!(n > 0);
            }
            assert_eq!(&reply[..4], b"pong");

            // While the WebSocket tunnel is live and open, worker active load MUST be 0.
            let (probe_tx, probe_rx) = oneshot::channel();
            handle.spawn(async move {
                let _ = probe_tx.send(active_conns());
            });
            assert_eq!(
                probe_rx.await.unwrap(),
                0,
                "open WebSocket tunnel must not count as active worker load"
            );

            // Close the tunnel and assert post-close access log fields remain intact.
            let _ = close_tx.send(());
            drop(client_tcp);
            up_task.await.unwrap();

            let (big_cap, after_cap, fields) = done_rx.await.unwrap();
            assert!(
                after_cap < 4096 && after_cap < big_cap,
                "Client::tunnel must compact RequestHead capacity ({big_cap} -> {after_cap})"
            );
            assert_eq!(fields.0, b"GET");
            assert_eq!(fields.1, "ws.test");
            assert_eq!(fields.2, "http://ws.test:8080");
            assert_eq!(fields.3, "/ws/room?token=\u{2026}");
            assert_eq!(fields.4.as_deref(), Some("CaphWS/2.0"));
            assert_eq!(fields.5.as_deref(), Some("https://client.example"));
            assert_eq!(fields.6, 101);
            assert!(fields.7 >= 4);
        });
    }

    #[test]
    fn idle_tls_connections_do_not_increment_active_load_while_inflight_requests_do() {
        use caph_codec::base64::pem;
        use caph_http::io::{read_buf, write_all};
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, ServerName},
        };
        use tokio::{
            net::{TcpListener, TcpStream},
            sync::oneshot,
        };

        use crate::{
            listeners::Listeners,
            workers::{Workers, active_conns},
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Upstream that pauses on /slow until released so we can observe active_conns == 1.
            let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = up_listener.local_addr().unwrap();
            let (seen_tx, seen_rx) = oneshot::channel::<()>();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let up_task = tokio::spawn(async move {
                let (mut up, _) = up_listener.accept().await.unwrap();
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = read_buf(&mut up, &mut buf).await.unwrap();
                    assert!(n > 0);
                }
                let _ = seen_tx.send(());
                let _ = release_rx.await;
                write_all(
                    &mut up,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                )
                .await
                .unwrap();
            });

            // Self-signed cert for real TLS HTTP/1.1 connections through `handshake_then_serve`.
            let dir = std::env::temp_dir().join(format!(
                "caph-server-m3-tls-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let issued =
                caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[])
                    .unwrap();
            std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
            std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let tls_client_cfg =
                caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();

            let tls_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let http_redirect_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip off\n}}\n\
                     https://localhost:{tls_port} {{\n  \
                       tls {}/cert.pem {}/key.pem\n  \
                       proxy /slow {up_addr}\n  \
                       respond /ok \"ok\"\n\
                     }}\n",
                    dir.display(),
                    dir.display()
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start(1).unwrap());
            let handle = workers.handles().next().unwrap().clone();
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let probe_active = |handle: &tokio::runtime::Handle| {
                let handle = handle.clone();
                async move {
                    let (tx, rx) = oneshot::channel();
                    handle.spawn(async move {
                        let _ = tx.send(active_conns());
                    });
                    rx.await.unwrap()
                }
            };

            // Open 4 real TLS HTTP/1.1 connections on the single worker.
            let mut clients = Vec::new();
            for _ in 0..4 {
                let tcp = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
                let tls = caph_tls::connect(
                    tcp,
                    Arc::clone(&tls_client_cfg),
                    ServerName::try_from("localhost").unwrap(),
                )
                .await
                .unwrap();
                clients.push(tls);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(shared.connections.load(Ordering::Relaxed), 4);

            // 1. Pre-request idle TLS connections must NOT count as active load.
            assert_eq!(
                probe_active(&handle).await,
                0,
                "pre-request idle TLS connections must report 0 active load"
            );

            // 2. Serve one keep-alive request on every TLS connection and let them sit idle.
            for c in &mut clients {
                write_all(c, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let mut reply = Vec::new();
                while !reply.ends_with(b"\r\n\r\nok") {
                    let n = read_buf(c, &mut reply).await.unwrap();
                    assert!(n > 0);
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(
                probe_active(&handle).await,
                0,
                "idle keep-alive TLS connections waiting in read_head must report 0 active load"
            );

            // 3. An in-flight active TLS request MUST increment active_conns to 1.
            write_all(
                &mut clients[0],
                b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
            seen_rx.await.unwrap();
            assert_eq!(
                probe_active(&handle).await,
                1,
                "in-flight TLS request must increment active load count to 1"
            );

            // 4. Once the response completes, active_conns drops right back to 0.
            let _ = release_tx.send(());
            let mut reply = Vec::new();
            while !reply.ends_with(b"\r\n\r\nslow") {
                let n = read_buf(&mut clients[0], &mut reply).await.unwrap();
                assert!(n > 0);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(
                probe_active(&handle).await,
                0,
                "completed keep-alive TLS request must release active load count back to 0"
            );

            drop(clients);
            listeners.stop_all();
            up_task.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn cold_resumed_plain_connection_preserves_elapsed_gap_and_stays_cold() {
        use std::time::Instant;

        use caph_http::{
            buf::RecvBuf,
            io::{read_buf, write_all},
        };
        use tokio::net::{TcpListener, TcpStream};

        use super::{Resumed, serve_plain_active};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let idle = shared.current().config.global.timeouts.idle;
            assert!(idle >= Duration::from_secs(30));

            let run_resumed = |elapsed_idle: Duration, preloaded: &'static [u8]| {
                let shared = Arc::clone(&shared);
                async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let mut client = TcpStream::connect(addr).await.unwrap();
                    let (server, peer) = listener.accept().await.unwrap();

                    let mut buf = RecvBuf::default();
                    let mut src = preloaded;
                    buf.read_from(&mut src).await.unwrap();
                    assert!(src.is_empty());

                    // Mirror cold resume: `parked_until = completed + idle`, so
                    // `completed = now - elapsed_idle` => `parked_until = now + (idle - elapsed_idle)`.
                    let parked_until = Instant::now() + (idle - elapsed_idle);
                    let resumed = Resumed {
                        parked_until,
                        cold: true,
                        buf,
                    };

                    let expected_responses = preloaded
                        .windows(4)
                        .filter(|w| *w == b"\r\n\r\n")
                        .count();
                    let reader = tokio::spawn(async move {
                        let mut data = Vec::new();
                        let mut seen = 0usize;
                        while seen < expected_responses {
                            let n = read_buf(&mut client, &mut data).await.unwrap();
                            assert!(n > 0);
                            seen = data.windows(6).filter(|w| *w == b"\r\n\r\nok").count();
                        }
                        // Keep the client socket open and quiet so `serve_plain_active` parks.
                        client
                    });

                    let (_stream, park, aborted_slow) =
                        serve_plain_active(&shared, server, peer, 8080, 8080, Some(resumed)).await;
                    let _keep_open = reader.await.unwrap();
                    assert!(!aborted_slow);
                    park
                }
            };

            // 1. Slow poller (10s >= WARM_FOR 5s) cold-resumed with pre-read bytes
            //    must preserve its 10s gap and park COLD (`warm == false`).
            let park_slow = run_resumed(
                Duration::from_secs(10),
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(
                matches!(park_slow, Some((_, false))),
                "10s cold-resumed poller must stay cold, got {park_slow:?}"
            );

            // 2. Faster poller (2s < WARM_FOR 5s) cold-resumed with pre-read bytes
            //    preserves its 2s gap and parks WARM (`warm == true`).
            let park_warm = run_resumed(
                Duration::from_secs(2),
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(
                matches!(park_warm, Some((_, true))),
                "2s cold-resumed poller must promote to warm, got {park_warm:?}"
            );

            // 3. Cold-resumed socket carrying TWO pipelined requests sets `gap = 0`
            //    on the second (`served == true && from_buf`) request and parks WARM.
            let park_pipelined = run_resumed(
                Duration::from_secs(10),
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(
                matches!(park_pipelined, Some((_, true))),
                "pipelined burst after cold resume must park warm, got {park_pipelined:?}"
            );

            // Ensure write_all import stays used if needed by keeping compiler quiet.
            let _ = write_all::<TcpStream>;
        });
    }

    #[test]
    fn pipelined_static_fast_path_refreshes_now_past_max_stale_age() {
        use std::time::Instant;

        use tokio::time::Sleep;

        use crate::module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse};

        /// Stream that feeds a single preloaded pipelined request buffer and
        /// delays the very first write across an async yield (`Poll::Pending`)
        /// past `MAX_STALE_AGE` (2s) before completing cleanly.
        struct DelayedFirstWriteStream {
            incoming: Vec<u8>,
            written: Vec<u8>,
            delay: Option<Pin<Box<Sleep>>>,
            delay_dur: Duration,
            delayed_once: bool,
        }
        impl ReadReady for DelayedFirstWriteStream {
            fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncRead for DelayedFirstWriteStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if !self.incoming.is_empty() {
                    let n = self.incoming.len().min(buf.remaining());
                    buf.put_slice(&self.incoming[..n]);
                    self.incoming.drain(..n);
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for DelayedFirstWriteStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !self.delayed_once {
                    let dur = self.delay_dur;
                    let sleep = self
                        .delay
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(dur)));
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.delay = None;
                    self.delayed_once = true;
                }
                self.written.extend_from_slice(bytes);
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for DelayedFirstWriteStream {}

        struct SleepModule(Duration);
        impl Module for SleepModule {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                std::thread::sleep(self.0);
                resp.set_status(200);
                resp.body_mut().extend_from_slice(b"slept");
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "caph-server-l6-stale-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("app.txt"), b"v1").unwrap();
            std::fs::write(dir.join("app2.txt"), b"v1").unwrap();

            let mut reg = ModuleRegistry::new();
            reg.register("sleep_mod", Arc::new(SleepModule(Duration::from_millis(2150))));

            let cfg = format!(
                "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  module /sleep sleep_mod\n  files {}\n}}\n",
                dir.display()
            );
            let shared = Shared::new_with_modules(
                caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap(),
                reg,
            )
            .unwrap();
            let peer = "127.0.0.1:4321".parse().unwrap();

            // 1. Warm cache for `app.txt` (`v1`) on this thread.
            let warm_stream = DelayedFirstWriteStream {
                incoming: b"GET /app.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                written: Vec::new(),
                delay: None,
                delay_dur: Duration::ZERO,
                delayed_once: true,
            };
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                warm_stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;

            // Overwrite `app.txt` on disk (`v2-updated`).
            std::fs::write(dir.join("app.txt"), b"v2-updated").unwrap();

            // 2. Pipeline `HEAD /app.txt` (0 body bytes, stalls 2.15s via async yield)
            //    + `GET /app.txt` in one buffer. The second request MUST refresh
            //    `Instant::now()`, see `> MAX_STALE_AGE` (2s), and serve `v2-updated`.
            let pipeline = concat!(
                "HEAD /app.txt HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /app.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
            );
            let shared_written = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            struct CaptureStream {
                inner: DelayedFirstWriteStream,
                out: Arc<std::sync::Mutex<Vec<u8>>>,
            }
            impl ReadReady for CaptureStream {
                fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    self.inner.poll_read_ready(cx)
                }
            }
            impl AsyncRead for CaptureStream {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_read(cx, buf)
                }
            }
            impl AsyncWrite for CaptureStream {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    bytes: &[u8],
                ) -> Poll<io::Result<usize>> {
                    let res = Pin::new(&mut self.inner).poll_write(cx, bytes);
                    if let Poll::Ready(Ok(n)) = res {
                        self.out.lock().unwrap().extend_from_slice(&bytes[..n]);
                    }
                    res
                }
                fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }
            impl Stream for CaptureStream {}

            let stream = CaptureStream {
                inner: DelayedFirstWriteStream {
                    incoming: pipeline.as_bytes().to_vec(),
                    written: Vec::new(),
                    delay: None,
                    delay_dur: Duration::from_millis(2150),
                    delayed_once: false,
                },
                out: Arc::clone(&shared_written),
            };
            let t0 = Instant::now();
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            assert!(t0.elapsed() >= Duration::from_secs(2));
            let wire = shared_written.lock().unwrap().clone();
            let text = String::from_utf8_lossy(&wire);
            assert!(
                text.contains("date: "),
                "first HEAD response should hit fast path: {text}"
            );
            assert!(
                text.ends_with("v2-updated"),
                "second pipelined GET must refresh Instant past MAX_STALE_AGE and serve fresh disk body, got: {text}"
            );

            // 3. Also test `serve_plain_active`: warm `app2.txt`, overwrite on disk,
            //    pipeline synchronous 2.15s `Module` + `GET /app2.txt` in one TCP write.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut c_warm = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s_warm, p_warm) = listener.accept().await.unwrap();
            let warm_task = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    super::serve_plain_active(&shared, s_warm, p_warm, 8080, 8080, None).await;
                }
            });
            caph_http::io::write_all(
                &mut c_warm,
                b"GET /app2.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut warm_resp = Vec::new();
            while caph_http::io::read_buf(&mut c_warm, &mut warm_resp).await.unwrap() > 0 {}
            warm_task.await.unwrap();
            assert!(warm_resp.ends_with(b"v1"));

            std::fs::write(dir.join("app2.txt"), b"v2-updated").unwrap();

            let mut c_pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (s_pipe, p_pipe) = listener.accept().await.unwrap();
            let pipe_task = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    super::serve_plain_active(&shared, s_pipe, p_pipe, 8080, 8080, None).await;
                }
            });
            let plain_pipe = concat!(
                "GET /sleep HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /app2.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
            );
            caph_http::io::write_all(&mut c_pipe, plain_pipe.as_bytes())
                .await
                .unwrap();
            let mut pipe_resp = Vec::new();
            while caph_http::io::read_buf(&mut c_pipe, &mut pipe_resp).await.unwrap() > 0 {}
            pipe_task.await.unwrap();
            let pipe_text = String::from_utf8_lossy(&pipe_resp);
            assert!(pipe_text.contains("slept"), "{pipe_text}");
            assert!(
                pipe_text.ends_with("v2-updated"),
                "plain pipelined static hit after slow module must refresh Instant and serve fresh disk body, got: {pipe_text}"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn worker_listener_registration_and_signal_polls_catch_panics() {
        use std::task::Waker;

        use tokio::{
            net::TcpListener,
            sync::{oneshot, watch},
        };

        use super::{
            WorkerListener, poll_listener_stop_or_shutdown, register_worker_listener_with,
        };
        use crate::workers::WorkerListenerSpec;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();

            // 1. A panic inside `WorkerListener::new` is caught, does not push
            //    a broken listener, and drops `ready` without sending so
            //    `Listeners::start` closes the dead worker's socket.
            let mut listeners = Vec::new();
            let (ready_tx, ready_rx) = oneshot::channel();
            register_worker_listener_with(0, 8080, ready_tx, &mut listeners, || {
                panic!("simulated WorkerListener::new panic");
            });
            assert!(listeners.is_empty());
            assert!(
                ready_rx.await.is_err(),
                "panicking registration must drop ready sender without acking"
            );

            // 2. A panic while polling `stop_fut` / `shutdown_fut` is caught,
            //    records crash backoff, replaces the broken future cleanly, and
            //    still honors a subsequent `stop` signal.
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (stop_tx, stop_rx) = watch::channel(false);
            let mut entry = WorkerListener::new(
                0,
                WorkerListenerSpec {
                    id: 1,
                    shared: Arc::clone(&shared),
                    listener,
                    port: 8080,
                    tls: false,
                    stop: stop_rx,
                },
            );
            entry.stop_fut = Box::pin(std::future::poll_fn(|_| {
                panic!("simulated stop_fut poll panic")
            }));

            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                !poll_listener_stop_or_shutdown(&mut entry, &mut cx),
                "panicking signal poll must be caught without unwinding"
            );
            assert!(
                entry.paused_until.is_some(),
                "caught signal poll panic must arm crash backoff"
            );
            assert_eq!(entry.crash_attempt, 1);

            // Polling again uses the freshly reconstructed futures (no panic).
            assert!(!poll_listener_stop_or_shutdown(&mut entry, &mut cx));

            // Signaling `stop` resolves the replacement future cleanly.
            stop_tx.send_replace(true);
            assert!(
                poll_listener_stop_or_shutdown(&mut entry, &mut cx),
                "rebuilt stop_fut must observe stop signal"
            );
            entry.stop_task();
        });
    }

    #[test]
    fn worker_listener_accept_err_backoff_keeps_beating_and_preserves_started_at() {
        use caph_obs::tasks::{State, snapshot};
        use tokio::{net::TcpListener, sync::watch};

        use super::{ACCEPT_ERR_BACKOFF, WorkerListener, handle_worker_listener_tick};
        use crate::workers::WorkerListenerSpec;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (_stop_tx, stop_rx) = watch::channel(false);
            let mut entry = WorkerListener::new(
                91,
                WorkerListenerSpec {
                    id: 91,
                    shared: Arc::clone(&shared),
                    listener,
                    port: 9091,
                    tls: false,
                    stop: stop_rx,
                },
            );
            let initial_started = entry.started_at;
            let task_name = entry.task.name().to_owned();

            // Wait briefly so we can verify heartbeat refreshes `since_beat`.
            std::thread::sleep(Duration::from_millis(25));
            let before_beat = snapshot()
                .into_iter()
                .find(|t| t.name == task_name)
                .expect("registered task")
                .since_beat;
            assert!(before_beat >= Duration::from_millis(20));

            // Simulate active ACCEPT_ERR_BACKOFF (State::Running, crashed == false):
            // a due heartbeat tick must still beat even while paused_until is in the future.
            let now = tokio::time::Instant::now();
            entry.crashed = false;
            entry.paused_until = Some(now + ACCEPT_ERR_BACKOFF);
            handle_worker_listener_tick(&mut entry, now, true);
            assert!(entry.paused_until.is_some());
            assert_eq!(entry.task.state(), State::Running);
            let after_beat = snapshot()
                .into_iter()
                .find(|t| t.name == task_name)
                .expect("registered task")
                .since_beat;
            assert!(
                after_beat < before_beat,
                "accept error backoff must still beat: before={before_beat:?}, after={after_beat:?}"
            );

            // Expiring ACCEPT_ERR_BACKOFF clears paused_until without resetting started_at.
            handle_worker_listener_tick(&mut entry, now + ACCEPT_ERR_BACKOFF, false);
            assert!(entry.paused_until.is_none());
            assert_eq!(
                entry.started_at, initial_started,
                "transient accept error recovery must not reset started_at"
            );

            // Contrast with crash backoff: State::Restarting skips beats while
            // crashed and resets started_at upon recovery.
            entry.record_crash(Box::new("simulated crash"));
            assert!(entry.crashed);
            assert_eq!(entry.task.state(), State::Restarting);
            let crash_until = entry.paused_until.expect("crash backoff");
            std::thread::sleep(Duration::from_millis(25));
            let before_crashed_tick = snapshot()
                .into_iter()
                .find(|t| t.name == task_name)
                .expect("registered task")
                .since_beat;
            handle_worker_listener_tick(&mut entry, tokio::time::Instant::now(), true);
            assert_eq!(entry.task.state(), State::Restarting);
            let after_crashed_tick = snapshot()
                .into_iter()
                .find(|t| t.name == task_name)
                .expect("registered task")
                .since_beat;
            assert!(
                after_crashed_tick >= before_crashed_tick,
                "crashed listener must not beat during Restarting backoff"
            );

            // Expiring crash backoff returns to Running and refreshes started_at.
            handle_worker_listener_tick(&mut entry, crash_until, false);
            assert!(!entry.crashed);
            assert!(entry.paused_until.is_none());
            assert_eq!(entry.task.state(), State::Running);
            assert!(entry.started_at > initial_started);
            entry.stop_task();
        });
    }

    #[test]
    fn static_content_type_cache_validates_and_caches_valid_and_invalid_without_bypassing_extra() {
        use super::format_h1_module_head;
        use crate::{h1_turn::cached_valid_content_type, module::ModuleResponse};

        static VALID_TRIM: &[u8] = b"  text/plain \t";
        static VALID_JSON: &[u8] = b"application/json";
        static INVALID_CRLF: &[u8] = b"text/plain\r\nX-Injected: 1";
        static INVALID_BLANK: &[u8] = b"   \t  ";
        static INVALID_EMPTY: &[u8] = b"";

        // First call populates cache; second call hits cache with exact result.
        for _ in 0..2 {
            assert_eq!(cached_valid_content_type(None), None);
            assert_eq!(
                cached_valid_content_type(Some(VALID_TRIM)),
                Some(&b"text/plain"[..])
            );
            assert_eq!(
                cached_valid_content_type(Some(VALID_JSON)),
                Some(&b"application/json"[..])
            );
            assert_eq!(cached_valid_content_type(Some(INVALID_CRLF)), None);
            assert_eq!(cached_valid_content_type(Some(INVALID_BLANK)), None);
            assert_eq!(cached_valid_content_type(Some(INVALID_EMPTY)), None);
        }

        // Dynamic `extra_headers` are ALWAYS validated and never bypassed even
        // when `content_type` hits the static cache.
        let mut resp = ModuleResponse::new();
        resp.set_content_type(VALID_JSON);
        resp.extra_headers
            .push((b"X-Good".to_vec(), b"  ok  ".to_vec()));
        resp.extra_headers
            .push((b"X-Evil".to_vec(), b"bad\r\nInjected: 1".to_vec()));
        resp.extra_headers
            .push((b"Content-Length".to_vec(), b"999".to_vec()));
        let mut wire = Vec::new();
        format_h1_module_head(&mut wire, 200, &resp, 5, false, &[], b"", true);
        let text = String::from_utf8(wire).unwrap();
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("X-Good: ok\r\n"));
        assert!(!text.contains("X-Evil"));
        assert!(!text.contains("Injected"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(!text.contains("Content-Length: 999"));
    }

    #[test]
    fn h1_fast_module_coalesced_vs_head_204_304_205_large_chunked_and_panic_framing() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::{
            net::{TcpListener, TcpStream},
            sync::watch,
        };

        use crate::module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse};

        struct MultiShapeModule;
        impl Module for MultiShapeModule {
            fn accepts_body(&self) -> bool {
                true
            }
            fn max_body_bytes(&self) -> usize {
                4096
            }
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                match req.path {
                    b"/small" => {
                        resp.set_status(200);
                        resp.set_content_type(b"text/plain");
                        resp.body_mut().extend_from_slice(b"body=");
                        resp.body_mut().extend_from_slice(req.body);
                    }
                    b"/204" => {
                        resp.set_status(204);
                        resp.set_body(b"must-be-suppressed");
                    }
                    b"/304" => {
                        resp.set_status(304);
                        resp.set_body(b"must-be-suppressed");
                    }
                    b"/205" => {
                        resp.set_status(205);
                        resp.set_body(b"must-be-suppressed");
                    }
                    b"/large" => {
                        resp.set_status(200);
                        resp.set_content_type(b"application/octet-stream");
                        resp.body_mut().resize(2048, b'L');
                    }
                    b"/panic" => {
                        panic!("simulated module panic on borrowed body");
                    }
                    _ => {
                        resp.set_status(404);
                        resp.set_body(b"missing");
                    }
                }
            }
        }

        async fn read_h1(
            stream: &mut TcpStream,
            buf: &mut Vec<u8>,
            head_only: bool,
        ) -> (u16, ResponseHead, Vec<u8>) {
            let mut head = ResponseHead::new();
            let consumed = loop {
                if let Some(n) = head.parse(buf, &Limits::default()).unwrap() {
                    break n;
                }
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                    .await
                    .expect("head timeout")
                    .unwrap();
                assert!(n > 0);
            };
            buf.drain(..consumed);
            let status = head.status();
            let cl = if head_only || matches!(status, 204 | 304) {
                0
            } else {
                head.content_length().unwrap_or(0) as usize
            };
            while buf.len() < cl {
                let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
                    .await
                    .expect("body timeout")
                    .unwrap();
                assert!(n > 0);
            }
            let body = buf.drain(..cl).collect();
            (status, head, body)
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register("multi", Arc::new(MultiShapeModule));
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n}\nhttp://localhost:8080 {\n  module /* multi\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = watch::channel(false);
            let server = tokio::spawn(accept_loop(shared, listener, 8080, false, stopped));

            let mut conn = TcpStream::connect(addr).await.unwrap();
            let mut buf = Vec::new();

            // 1. Single-chunk zero-copy POST -> coalesced scalar 200 response.
            write_all(
                &mut conn,
                b"POST /small HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n20\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            let (st, head, body) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(st, 200);
            assert_eq!(head.content_length(), Some(7));
            assert_eq!(body, b"body=20");

            // 2. HEAD on /large emits Content-Length: 2048 with zero body bytes.
            write_all(
                &mut conn,
                b"HEAD /large HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
            let (st, head, body) = read_h1(&mut conn, &mut buf, true).await;
            assert_eq!(st, 200);
            assert_eq!(head.content_length(), Some(2048));
            assert!(body.is_empty());

            // 3. GET /large (> 1024 B) takes vectored path and delivers full 2048 B.
            write_all(&mut conn, b"GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let (st, head, body) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(st, 200);
            assert_eq!(head.content_length(), Some(2048));
            assert_eq!(body, vec![b'L'; 2048]);

            // 4. 204 and 304 omit Content-Length and body; 205 emits Content-Length: 0 and no body.
            write_all(
                &mut conn,
                concat!(
                    "GET /204 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    "GET /304 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    "GET /205 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let (st204, h204, b204) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!((st204, h204.content_length(), b204.is_empty()), (204, None, true));
            let (st304, h304, b304) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!((st304, h304.content_length(), b304.is_empty()), (304, None, true));
            let (st205, h205, b205) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(
                (st205, h205.content_length(), b205.is_empty()),
                (205, Some(0), true)
            );

            // 5. Pipelined panicking module on a borrowed chunked POST MUST consume
            //    its request body before replying 500 so the pipelined follow-up
            //    request parses cleanly with zero framing desync!
            write_all(
                &mut conn,
                concat!(
                    "POST /panic HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nboom\r\n0\r\n\r\n",
                    "POST /small HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nok",
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let (st_p, _, _) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(st_p, 500);
            let (st_ok, _, body_ok) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(st_ok, 200);
            assert_eq!(body_ok, b"body=ok");

            // 6. Malformed chunked POST returns 400 and closes cleanly.
            write_all(
                &mut conn,
                b"POST /small HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiBAD",
            )
            .await
            .unwrap();
            let (st_bad, _, _) = read_h1(&mut conn, &mut buf, false).await;
            assert_eq!(st_bad, 400);
            assert_eq!(read_buf(&mut conn, &mut buf).await.unwrap(), 0);

            let _ = stop.send(true);
            server.await.unwrap();
        });
    }

    #[test]
    fn accept_timer_expired_rearm_advances_deadlines_without_livelock() {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            task::{Wake, Waker},
        };

        use tokio::{
            net::TcpListener,
            sync::{mpsc, oneshot, watch},
        };

        use super::{
            AcceptTimer, WorkerListener, accept_on_with_tick, handle_worker_listener_tick,
            run_worker_accept_root_with_tick,
        };
        use crate::{
            supervise::TICK,
            tls_admission::TlsAdmission,
            workers::{WorkerBalance, WorkerCmd, WorkerListenerSpec, WorkerSlot},
        };

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let wakes = Arc::new(CountWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);

            // 1. Direct state-machine reproduction of Nexus-A H1:
            //    Listener 1 expires while Phase 2 runs past BOTH Listener 2's
            //    `paused_until` AND `next_beat`. Rearming with the already-elapsed
            //    `due` MUST mark `due_now` so the very next poll processes expiry,
            //    unpauses Listener 2, advances `next_beat`, and sleeps cleanly.
            let t0 = tokio::time::Instant::now();
            let mut timer = std::pin::pin!(tokio::time::sleep_until(t0));
            let mut state = AcceptTimer::new(None);
            let l_sock = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (_s_tx, s_rx) = watch::channel(false);
            let mut entry = WorkerListener::new(
                92,
                WorkerListenerSpec {
                    id: 92,
                    shared: Arc::clone(&shared),
                    listener: l_sock,
                    port: 9092,
                    tls: false,
                    stop: s_rx,
                },
            );
            let mut next_beat = t0 + Duration::from_millis(12);
            entry.paused_until = Some(t0 + Duration::from_millis(8));
            tokio::time::sleep(Duration::from_millis(25)).await;

            // Both `entry.paused_until` and `next_beat` have already elapsed.
            let due = entry.paused_until.map_or(next_beat, |u| next_beat.min(u));
            assert!(
                state.rearm(timer.as_mut(), due, &mut cx),
                "rearm on already-elapsed deadline must signal immediate repoll"
            );
            let fired = state
                .poll_expired(timer.as_mut(), &mut cx)
                .expect("next poll MUST process expired rearm deadline");
            assert_eq!(fired, due);
            let now = tokio::time::Instant::now().max(fired);
            let beat_due = now >= next_beat;
            assert!(beat_due);
            next_beat = now + TICK;
            handle_worker_listener_tick(&mut entry, now, beat_due);
            assert!(
                entry.paused_until.is_none(),
                "paused listener must unpause cleanly"
            );
            assert!(
                !state.rearm(timer.as_mut(), next_beat, &mut cx),
                "rearm with future deadline must sleep cleanly without livelock"
            );
            assert_eq!(state.poll_expired(timer.as_mut(), &mut cx), None);
            entry.stop_task();

            // 2. End-to-end `run_worker_accept_root_with_tick`: sleep past 2
            //    ticks and verify bounded polls (zero 100% CPU self-wake loop).
            let short_tick = Duration::from_millis(15);
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (stop_worker_tx, stop_worker_rx) = oneshot::channel();
            let (handoff_tx, handoff_rx) = mpsc::channel(8);
            let balance = Arc::new(WorkerBalance::new(vec![Arc::new(WorkerSlot::new(
                Arc::new(TlsAdmission::new()),
                handoff_tx,
            ))]));
            let mut root = std::pin::pin!(run_worker_accept_root_with_tick(
                0,
                cmd_rx,
                stop_worker_rx,
                Arc::clone(&balance),
                handoff_rx,
                short_tick,
            ));

            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (stop_tx, stop_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = oneshot::channel();
            cmd_tx
                .send(WorkerCmd::AddListener {
                    spec: WorkerListenerSpec {
                        id: 700,
                        shared: Arc::clone(&shared),
                        listener,
                        port: 8080,
                        tls: false,
                        stop: stop_rx,
                    },
                    ready: ready_tx,
                })
                .unwrap();

            assert!(root.as_mut().poll(&mut cx).is_pending());
            ready_rx.await.unwrap();

            // Sleep past 2 ticks so the armed timer has expired before re-polling.
            tokio::time::sleep(Duration::from_millis(40)).await;
            wakes.0.store(0, Ordering::SeqCst);
            let mut polls = 0usize;
            loop {
                let before = wakes.0.load(Ordering::SeqCst);
                assert!(root.as_mut().poll(&mut cx).is_pending());
                polls += 1;
                assert!(
                    polls <= 4,
                    "run_worker_accept_root livelocked after expired timer"
                );
                if wakes.0.load(Ordering::SeqCst) == before {
                    break;
                }
            }
            stop_tx.send_replace(true);
            let _ = stop_worker_tx.send(());
            assert!(root.as_mut().poll(&mut cx).is_ready());

            // 3. End-to-end `accept_on_with_tick`: sleep past 2 ticks BEFORE
            //    first poll so initial `next_beat` is already expired, and verify
            //    clean advance and sleep with zero livelock.
            let listener2 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (stop_tx2, stop_rx2) = watch::channel(false);
            let mut accept_fut = std::pin::pin!(accept_on_with_tick(
                Arc::clone(&shared),
                listener2,
                8080,
                false,
                stop_rx2,
                caph_obs::tasks::Heartbeat::detached(),
                None,
                short_tick,
            ));
            tokio::time::sleep(Duration::from_millis(40)).await;
            wakes.0.store(0, Ordering::SeqCst);
            let mut polls2 = 0usize;
            loop {
                let before = wakes.0.load(Ordering::SeqCst);
                assert!(accept_fut.as_mut().poll(&mut cx).is_pending());
                polls2 += 1;
                assert!(
                    polls2 <= 4,
                    "accept_on_with_tls_admission livelocked after expired timer"
                );
                if wakes.0.load(Ordering::SeqCst) == before {
                    break;
                }
            }
            stop_tx2.send_replace(true);
            assert!(accept_fut.as_mut().poll(&mut cx).is_ready());
        });
    }

    #[test]
    fn phase1_tls_handoff_quantum_splits_with_local_tls_and_reclaims_in_phase3() {
        use std::{task::Waker, time::Instant};

        use tokio::{net::TcpListener, sync::mpsc};

        use super::{ACCEPT_BATCH, ConnGuard, drain_handoff_rx, phase1_handoff_limits};
        use crate::{
            tls_admission::{TLS_ACCEPT_QUANTUM, TlsAdmission},
            workers::{HandedOffConn, WorkerSlot},
        };

        assert_eq!(
            phase1_handoff_limits(1, true),
            (ACCEPT_BATCH / 2, TLS_ACCEPT_QUANTUM / 2)
        );
        assert_eq!(
            phase1_handoff_limits(1, false),
            (ACCEPT_BATCH / 2, TLS_ACCEPT_QUANTUM)
        );
        assert_eq!(
            phase1_handoff_limits(0, false),
            (ACCEPT_BATCH, TLS_ACCEPT_QUANTUM)
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let caps = shared.admission.caps(&shared.current().config.global);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let adm = Arc::new(TlsAdmission::with_limits(32, 16));
            let (tx, mut rx) = mpsc::channel(32);
            let slot = Arc::new(WorkerSlot::new(Arc::clone(&adm), tx));

            // Queue 20 handed-off TLS sockets (> TLS_ACCEPT_QUANTUM = 16).
            let mut clients = Vec::with_capacity(20);
            for _ in 0..20 {
                clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
                let (srv, peer) = listener.accept().await.unwrap();
                let permit = adm.try_acquire_pending().unwrap();
                slot.try_send(HandedOffConn {
                    shared: Arc::clone(&shared),
                    stream: srv.into_std().unwrap(),
                    peer,
                    port: 8443,
                    local_port: 8443,
                    is_tls: true,
                    accepted_at: Instant::now(),
                    admitted: shared.admission.admit(peer.ip(), caps, false).unwrap(),
                    conn: ConnGuard::with_worker(Arc::clone(&shared), Some(slot.acquire_conn())),
                    tls_permit: Some(permit),
                })
                .unwrap();
            }

            let mut cx = Context::from_waker(Waker::noop());
            let mut handoff_open = true;
            let mut accepted_total = 0usize;
            let mut tls_accepted = 0usize;

            // Phase 1 with an unpaused local TLS listener caps handed-off TLS at 8.
            let (p1_total, p1_tls) = phase1_handoff_limits(1, true);
            let more_after_p1 = drain_handoff_rx(
                &mut cx,
                &mut rx,
                &mut handoff_open,
                &adm,
                &mut accepted_total,
                &mut tls_accepted,
                p1_total,
                p1_tls,
            );
            assert!(more_after_p1);
            assert_eq!(accepted_total, TLS_ACCEPT_QUANTUM / 2);
            assert_eq!(tls_accepted, TLS_ACCEPT_QUANTUM / 2);

            // Suppose Phase 2 local TLS listener was idle (0 local accepts):
            // Phase 3 reclaims up to the full TLS_ACCEPT_QUANTUM (16).
            let more_after_p3 = drain_handoff_rx(
                &mut cx,
                &mut rx,
                &mut handoff_open,
                &adm,
                &mut accepted_total,
                &mut tls_accepted,
                ACCEPT_BATCH,
                TLS_ACCEPT_QUANTUM,
            );
            assert!(more_after_p3);
            assert_eq!(accepted_total, TLS_ACCEPT_QUANTUM);
            assert_eq!(tls_accepted, TLS_ACCEPT_QUANTUM);

            // Drain remaining 4 in the next tick.
            let mut next_total = 0usize;
            let mut next_tls = 0usize;
            let more_next = drain_handoff_rx(
                &mut cx,
                &mut rx,
                &mut handoff_open,
                &adm,
                &mut next_total,
                &mut next_tls,
                ACCEPT_BATCH,
                TLS_ACCEPT_QUANTUM,
            );
            assert!(!more_next);
            assert_eq!(next_total, 4);
            assert_eq!(next_tls, 4);

            drop(clients);
            tokio::task::yield_now().await;
        });
    }

    #[test]
    fn aggregate_transient_accept_error_budget_bounds_multi_listener_abort_storms() {
        use super::{ACCEPT_BATCH, AcceptTickBudget};
        use crate::tls_admission::TLS_ACCEPT_QUANTUM;

        // 1. 8 plain listeners in an abort-storm must stop at ACCEPT_BATCH (64)
        //    aggregate transient errors, NOT 8 * 64 = 512.
        let mut budget = AcceptTickBudget::new(0, 0);
        let mut total_polls = 0usize;
        for _listener in 0..8 {
            if !budget.can_continue_tick() {
                break;
            }
            while budget.can_poll_listener(false) {
                total_polls += 1;
                if !budget.record_transient_err(false) {
                    break;
                }
            }
        }
        assert_eq!(total_polls, ACCEPT_BATCH);
        assert_eq!(budget.transient_errs_total, ACCEPT_BATCH);
        assert!(budget.needs_repoll());

        // 2. 4 TLS listeners in an abort-storm + 1 healthy plain listener:
        //    aggregate TLS transient errors stop at TLS_ACCEPT_QUANTUM (16),
        //    NOT 4 * 16 = 64, and the plain listener still accepts in the same tick.
        let mut mixed = AcceptTickBudget::new(0, 0);
        let mut tls_polls = 0usize;
        for _tls_listener in 0..4 {
            if !mixed.can_poll_listener(true) {
                continue;
            }
            while mixed.can_poll_listener(true) {
                tls_polls += 1;
                if !mixed.record_transient_err(true) {
                    break;
                }
            }
        }
        assert_eq!(tls_polls, TLS_ACCEPT_QUANTUM);
        assert_eq!(mixed.tls_transient_errs, TLS_ACCEPT_QUANTUM);
        assert!(!mixed.can_poll_listener(true));
        // Plain HTTP listener on the exact same worker stays completely unstarved.
        assert!(mixed.can_poll_listener(false));
        mixed.record_accepted(false);
        assert_eq!(mixed.accepted_total, 1);
        assert!(mixed.needs_repoll());
    }

    #[test]
    fn pipelined_head_static_hits_past_max_batch_reuse_reset_batch_cleanly() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::net::{TcpListener, TcpStream};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-head-batch-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("app.txt"), b"hello-head-batch").unwrap();
            let cfg = format!(
                "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let shared =
                Shared::new(caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Warm static file cache first.
            let mut c_warm = TcpStream::connect(addr).await.unwrap();
            let (s_warm, p_warm) = listener.accept().await.unwrap();
            let warm_task = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    super::serve_plain_active(&shared, s_warm, p_warm, 8080, 8080, None).await;
                }
            });
            write_all(
                &mut c_warm,
                b"GET /app.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut warm_buf = Vec::new();
            while read_buf(&mut c_warm, &mut warm_buf).await.unwrap() > 0 {}
            warm_task.await.unwrap();
            assert!(warm_buf.ends_with(b"hello-head-batch"));

            // Pipeline 24 HEAD requests (> MAX_BATCH_REUSE = 16) + 1 final GET.
            let mut c_pipe = TcpStream::connect(addr).await.unwrap();
            let (s_pipe, p_pipe) = listener.accept().await.unwrap();
            let pipe_task = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    super::serve_plain_active(&shared, s_pipe, p_pipe, 8080, 8080, None).await;
                }
            });
            let mut reqs = String::new();
            for _ in 0..24 {
                reqs.push_str("HEAD /app.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            }
            reqs.push_str("GET /app.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n");
            write_all(&mut c_pipe, reqs.as_bytes()).await.unwrap();

            let mut buf = Vec::new();
            for i in 0..25 {
                let mut head = ResponseHead::new();
                let consumed = loop {
                    if let Some(n) = head.parse(&buf, &Limits::default()).unwrap() {
                        break n;
                    }
                    let n = tokio::time::timeout(
                        Duration::from_secs(3),
                        read_buf(&mut c_pipe, &mut buf),
                    )
                    .await
                    .expect("response head timeout")
                    .unwrap();
                    assert!(n > 0, "unexpected EOF on response {i}");
                };
                buf.drain(..consumed);
                assert_eq!(head.status(), 200);
                assert_eq!(head.content_length(), Some(16));
                if i == 24 {
                    while buf.len() < 16 {
                        assert!(read_buf(&mut c_pipe, &mut buf).await.unwrap() > 0);
                    }
                    assert_eq!(&buf[..16], b"hello-head-batch");
                }
            }
            pipe_task.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn stage1_client_hello_status_blocks_partial_and_fragmented_stalls() {
        use super::{MAX_STAGE1_CLIENT_HELLO_BYTES, Stage1Need, stage1_client_hello_status};

        assert_eq!(stage1_client_hello_status(&[]), Stage1Need::More);
        // Non-handshake (plain HTTP on HTTPS port) fast-fails immediately.
        assert_eq!(stage1_client_hello_status(b"GET /"), Stage1Need::Ready);
        // 1-byte and 5-byte incomplete handshake records stay in Stage 1.
        assert_eq!(stage1_client_hello_status(&[0x16]), Stage1Need::More);
        assert_eq!(
            stage1_client_hello_status(&[0x16, 0x03, 0x01, 0x00, 0x40]),
            Stage1Need::More
        );
        // 1-byte and 4-byte fragmented TLS records with incomplete ClientHello
        // stay in Stage 1 instead of bypassing into Stage 2.
        assert_eq!(
            stage1_client_hello_status(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x01]),
            Stage1Need::More
        );
        assert_eq!(
            stage1_client_hello_status(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x40]),
            Stage1Need::More
        );
        // Complete single-record ClientHello (4-byte handshake header + 4-byte body).
        assert_eq!(
            stage1_client_hello_status(&[
                0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 1, 2, 3, 4
            ]),
            Stage1Need::Ready
        );
        // Complete 2-record fragmented ClientHello becomes Ready once all bytes arrive.
        assert_eq!(
            stage1_client_hello_status(&[
                0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x04, 0x16, 0x03, 0x01, 0x00, 0x04,
                1, 2, 3, 4
            ]),
            Stage1Need::Ready
        );
        // Zero-length handshake record or non-ClientHello handshake message fast-fails.
        assert_eq!(
            stage1_client_hello_status(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            Stage1Need::Ready
        );
        assert_eq!(
            stage1_client_hello_status(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]),
            Stage1Need::Ready
        );
        // Stage 1 caps buffering at 16 KiB even for oversized record lengths.
        let mut oversized = vec![0x00u8; MAX_STAGE1_CLIENT_HELLO_BYTES];
        oversized[..5].copy_from_slice(&[0x16, 0x03, 0x01, 0x40, 0x00]);
        assert_eq!(stage1_client_hello_status(&oversized), Stage1Need::Ready);
    }

    #[test]
    fn module_panic_after_reload_uses_matched_generation_response_headers() {
        use caph_http::{buf::RecvBuf, h1::Limits, io::read_buf};
        use tokio::net::{TcpListener, TcpStream};

        use crate::{
            h1_turn::{FastHostCache, SyncTurnCtx, SyncTurnOutcome, TurnWork, run_sync_h1_turn},
            module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
            runtime::Shared,
        };

        struct BoomMod;
        impl Module for BoomMod {
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {
                panic!("boom-cross-reload");
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register("boom", Arc::new(BoomMod));
            let cfg_gen1 = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n}\n\
                 http://a.test:8080 {\n  header X-Gen \"gen1-a\"\n  respond \"a\"\n}\n\
                 http://b.test:8080 {\n  header X-Gen \"gen1-b\"\n  module /boom boom\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg_gen1, reg).unwrap();
            let rt_gen1 = shared.current();
            assert_eq!(rt_gen1.generation, 1);

            let limits = Limits::default();
            let mut work = TurnWork::new();
            let mut host = FastHostCache::empty();
            let ctx = SyncTurnCtx {
                runtime: &rt_gen1,
                limits: &limits,
                peer: "127.0.0.1:44444".parse().unwrap(),
                port: 8080,
                local_port: 8080,
                shutting_down: false,
                shed_keep_alive: false,
                epoch_secs: Some(784_111_777),
                now_instant: None,
            };
            let req = b"GET /boom HTTP/1.1\r\nHost: b.test\r\n\r\n";
            let SyncTurnOutcome::ModulePanicked {
                runtime: matched_rt,
                site_index,
                head_only,
                keep_alive,
                ..
            } = run_sync_h1_turn(req, &mut work, &ctx, &mut host, |_| Ok(0))
            else {
                panic!("expected ModulePanicked");
            };
            assert_eq!(site_index, 1);
            assert!(!head_only);
            assert!(Arc::ptr_eq(&matched_rt, &rt_gen1));

            // Reload config BEFORE writing the 500 response: gen 2 swaps site 0/1
            // and replaces headers at site index 1 with a different site's headers.
            let cfg_gen2 = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n}\n\
                 http://b.test:8080 {\n  header X-Gen \"gen2-b\"\n  module /boom boom\n}\n\
                 http://c.test:8080 {\n  header X-Gen \"gen2-wrong-site\"\n  respond \"c\"\n}\n",
                &|_| None,
            )
            .unwrap();
            shared.reload(cfg_gen2).unwrap();
            assert_eq!(shared.generation(), 2);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();

            let srv = tokio::spawn(async move {
                let (mut stream, _, _) = super::finish_plain_module_panic_and_continue(
                    &shared,
                    server,
                    peer,
                    8080,
                    8080,
                    RecvBuf::default(),
                    matched_rt,
                    site_index,
                    head_only,
                    false && keep_alive,
                    super::ColdTiming::default(),
                )
                .await;
                let _ = caph_http::io::shutdown(&mut stream).await;
            });

            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while read_buf(&mut client, &mut resp).await.unwrap() > 0 {}
            })
            .await
            .unwrap();
            srv.await.unwrap();

            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 500"), "got {text:?}");
            assert!(
                text.contains("X-Gen: gen1-b\r\n"),
                "expected gen1-b header from matched runtime snapshot, got {text:?}"
            );
            assert!(
                !text.contains("gen2"),
                "reloaded gen2 headers must not bleed into gen1 500 recovery: {text:?}"
            );
        });
    }

    #[test]
    fn cold_response_continuation_preserves_keep_alive_rhythm() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::net::{TcpListener, TcpStream};

        use crate::{
            module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
            runtime::Shared,
        };

        struct SmallAndBigMod;
        impl Module for SmallAndBigMod {
            fn needs_headers(&self) -> bool {
                false
            }
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                if req.path == b"/big" {
                    // > 1 KiB body triggers `PreparedResponse` cold continuation.
                    resp.body_mut().resize(2048, b'B');
                } else {
                    resp.set_body(b"ok");
                }
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register("mod", Arc::new(SmallAndBigMod));
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n  timeouts {\n    idle 5s\n  }\n}\n\
                 http://localhost:8080 {\n  module mod\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            server.set_nodelay(true).unwrap();

            let shared_srv = Arc::clone(&shared);
            let srv = tokio::spawn(async move {
                super::serve_plain_active(&shared_srv, server, peer, 8080, 8080, None).await
            });

            async fn read_resp(stream: &mut TcpStream, buf: &mut Vec<u8>) -> u16 {
                let mut head = ResponseHead::new();
                let consumed = loop {
                    if let Some(n) = head.parse(buf, &Limits::default()).unwrap() {
                        break n;
                    }
                    let n = tokio::time::timeout(Duration::from_secs(2), read_buf(stream, buf))
                        .await
                        .expect("response head timeout")
                        .unwrap();
                    assert!(n > 0);
                };
                buf.drain(..consumed);
                let cl: usize = head
                    .header(b"content-length")
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                while buf.len() < cl {
                    let n = tokio::time::timeout(Duration::from_secs(2), read_buf(stream, buf))
                        .await
                        .expect("response body timeout")
                        .unwrap();
                    assert!(n > 0);
                }
                buf.drain(..cl);
                head.status()
            }

            let mut buf = Vec::new();
            write_all(&mut client, b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(read_resp(&mut client, &mut buf).await, 200);

            // Step rhythm smoothly up from the 10 ms initial quiet window so
            // `serve_plain_active` stays active up to a ~45 ms rhythm
            // (quiet window ~135 ms, well above the 10 ms `None` default).
            for ramp_ms in [5u64, 10, 20] {
                tokio::time::sleep(Duration::from_millis(ramp_ms)).await;
                write_all(&mut client, b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                assert_eq!(read_resp(&mut client, &mut buf).await, 200);
            }

            tokio::time::sleep(Duration::from_millis(45)).await;
            write_all(&mut client, b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(read_resp(&mut client, &mut buf).await, 200);

            let after_big = std::time::Instant::now();
            let (_stream, park, aborted) = tokio::time::timeout(Duration::from_secs(2), srv)
                .await
                .expect("serve_plain_active must park cleanly")
                .unwrap();
            let waited = after_big.elapsed();
            assert!(!aborted);
            let (_deadline, warm) = park.expect("connection should park");
            assert!(
                warm,
                "45 ms rhythm (< WARM_FOR) must preserve warm parking flag across cold continuation"
            );
            assert!(
                waited >= Duration::from_millis(80),
                "quiet window should reflect ~45 ms rhythm (~135 ms), not 10 ms default (waited={waited:?})"
            );
        });
    }

    #[test]
    fn compact_tokio_head_module_panic_suppresses_body_and_preserves_keep_alive() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::net::{TcpListener, TcpStream};

        use crate::{
            module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
            runtime::Shared,
        };

        struct PanicHandleMod;
        impl Module for PanicHandleMod {
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {
                panic!("compact-head-handle-boom");
            }
        }

        struct PanicAcceptsMod;
        impl Module for PanicAcceptsMod {
            fn accepts_body(&self) -> bool {
                panic!("compact-head-accepts-boom");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicMaxBytesMod;
        impl Module for PanicMaxBytesMod {
            fn accepts_body(&self) -> bool {
                true
            }
            fn max_body_bytes(&self) -> usize {
                panic!("compact-head-max-boom");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct PanicAcceptsEmptyMod;
        impl Module for PanicAcceptsEmptyMod {
            fn accepts_empty_headers(&self) -> bool {
                panic!("compact-head-empty-boom");
            }
            fn handle(&self, _req: &ModuleRequest<'_>, _resp: &mut ModuleResponse) {}
        }

        struct OkMod;
        impl Module for OkMod {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"alive");
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register("boom", Arc::new(PanicHandleMod));
            reg.register("pa", Arc::new(PanicAcceptsMod));
            reg.register("pm", Arc::new(PanicMaxBytesMod));
            reg.register("pe", Arc::new(PanicAcceptsEmptyMod));
            reg.register("ok", Arc::new(OkMod));
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n  timeouts {\n    idle 5s\n  }\n}\n\
                 http://localhost:8080 {\n\
                   header X-Site \"head-compact\"\n\
                   module /boom boom\n\
                   module /pa pa\n\
                   module /pm pm\n\
                   module /pe pe\n\
                   module /ok ok\n\
                 }\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();

            // 1. HEAD panic in Module::handle followed immediately by GET /ok on
            //    the SAME keep-alive TCP connection must emit 0 body bytes on
            //    500 (with Content-Length: 26) and cleanly parse the 2nd response.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            server.set_nodelay(true).unwrap();
            let shared_srv = Arc::clone(&shared);
            let srv = tokio::spawn(async move {
                let (mut s, _, _) =
                    super::serve_plain_active(&shared_srv, server, peer, 8080, 8080, None).await;
                let _ = caph_http::io::shutdown(&mut s).await;
            });

            write_all(
                &mut client,
                b"HEAD /boom HTTP/1.1\r\nHost: localhost\r\n\r\n\
                  GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let mut wire = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while read_buf(&mut client, &mut wire).await.unwrap() > 0 {}
            })
            .await
            .expect("compact HEAD panic + keep-alive GET must complete cleanly");
            srv.await.unwrap();

            // Parse 1st response (500 to HEAD): MUST have Content-Length: 26 and 0 body bytes.
            let mut h1 = ResponseHead::new();
            let end1 = h1
                .parse(&wire, &Limits::default())
                .unwrap()
                .expect("1st response head complete");
            assert_eq!(h1.status(), 500);
            assert_eq!(h1.header(b"content-length"), Some(&b"26"[..]));
            assert_eq!(h1.header(b"x-site"), Some(&b"head-compact"[..]));

            // The VERY NEXT byte after end1 MUST start the 2nd HTTP/1.1 200 response!
            let rest = &wire[end1..];
            assert!(
                rest.starts_with(b"HTTP/1.1 200 OK\r\n"),
                "expected 0 body bytes after HEAD 500 head, got {:?}",
                String::from_utf8_lossy(rest)
            );
            let mut h2 = ResponseHead::new();
            let end2 = h2
                .parse(rest, &Limits::default())
                .unwrap()
                .expect("2nd response head complete");
            assert_eq!(h2.status(), 200);
            assert_eq!(h2.header(b"content-length"), Some(&b"5"[..]));
            assert_eq!(&rest[end2..], b"alive");

            // 2. Metadata panics on HEAD (accepts_body, max_body_bytes, accepts_empty_headers)
            //    must also suppress body bytes while keeping Content-Length: 26.
            let meta_cases: &[(&str, &[u8])] = &[
                (
                    "accepts_body",
                    b"HEAD /pa HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi",
                ),
                (
                    "max_body_bytes",
                    b"HEAD /pm HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi",
                ),
                (
                    "accepts_empty_headers",
                    b"HEAD /pe HTTP/1.1\r\nHost: localhost\r\n\r\n",
                ),
            ];
            for &(label, raw_req) in meta_cases {
                let mut c = TcpStream::connect(addr).await.unwrap();
                c.set_nodelay(true).unwrap();
                let (s, p) = listener.accept().await.unwrap();
                s.set_nodelay(true).unwrap();
                let sh = Arc::clone(&shared);
                let task = tokio::spawn(async move {
                    let (mut st, _, _) =
                        super::serve_plain_active(&sh, s, p, 8080, 8080, None).await;
                    let _ = caph_http::io::shutdown(&mut st).await;
                });
                write_all(&mut c, raw_req).await.unwrap();
                let mut out = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while read_buf(&mut c, &mut out).await.unwrap() > 0 {}
                })
                .await
                .unwrap_or_else(|_| panic!("{label}: HEAD metadata panic timed out"));
                task.await.unwrap();
                let mut h = ResponseHead::new();
                let end = h
                    .parse(&out, &Limits::default())
                    .unwrap()
                    .expect("metadata panic head complete");
                assert_eq!(h.status(), 500, "{label}");
                assert_eq!(h.header(b"content-length"), Some(&b"26"[..]), "{label}");
                assert!(
                    out[end..].is_empty(),
                    "{label}: HEAD 500 must emit 0 body bytes, got {:?}",
                    String::from_utf8_lossy(&out[end..])
                );
            }
        });
    }

    #[test]
    fn h1_module_headers_parity_across_single_write_split_write_and_slow_paths() {
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use tokio::net::{TcpListener, TcpStream};

        use crate::{
            module::{Module, ModuleHeaders, ModuleRegistry, ModuleRequest, ModuleResponse},
            runtime::Shared,
        };

        struct ProbeMod {
            want_headers: bool,
            opt_in_empty: bool,
        }
        impl Module for ProbeMod {
            fn needs_headers(&self) -> bool {
                self.want_headers
            }
            fn accepts_empty_headers(&self) -> bool {
                self.opt_in_empty
            }
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                let tag = match req.headers {
                    ModuleHeaders::Head(_) => "Head",
                    ModuleHeaders::Fields { .. } => "Fields",
                    ModuleHeaders::Slice(_) => "Slice",
                    ModuleHeaders::Empty => "Empty",
                };
                let probe = req.headers.get(b"x-probe").unwrap_or(b"none");
                let count = req.headers.iter().count();
                let body = format!("{tag}:{}:{count}", String::from_utf8_lossy(probe));
                resp.set_body(body.as_bytes());
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut reg = ModuleRegistry::new();
            reg.register(
                "no_hdr_default",
                Arc::new(ProbeMod {
                    want_headers: false,
                    opt_in_empty: false,
                }),
            );
            reg.register(
                "opt_empty",
                Arc::new(ProbeMod {
                    want_headers: false,
                    opt_in_empty: true,
                }),
            );
            let cfg = caph_config::load_str(
                "Caphfile",
                "{\n  access_log off\n  timeouts {\n    idle 5s\n  }\n}\n\
                 http://localhost:8080 {\n\
                   module /no no_hdr_default\n\
                   module /empty opt_empty\n\
                 }\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new_with_modules(cfg, reg).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            async fn exchange_single(
                addr: std::net::SocketAddr,
                listener: &TcpListener,
                shared: &Arc<Shared>,
                parts: &[&[u8]],
            ) -> Vec<u8> {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.set_nodelay(true).unwrap();
                let (server, peer) = listener.accept().await.unwrap();
                server.set_nodelay(true).unwrap();
                let sh = Arc::clone(shared);
                let srv = tokio::spawn(async move {
                    let (mut s, _, _) =
                        super::serve_plain_active(&sh, server, peer, 8080, 8080, None).await;
                    let _ = caph_http::io::shutdown(&mut s).await;
                });
                for (idx, part) in parts.iter().enumerate() {
                    if idx > 0 {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    write_all(&mut client, part).await.unwrap();
                }
                let mut raw = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while read_buf(&mut client, &mut raw).await.unwrap() > 0 {}
                })
                .await
                .unwrap();
                srv.await.unwrap();
                let mut h = ResponseHead::new();
                let end = h.parse(&raw, &Limits::default()).unwrap().unwrap();
                assert_eq!(h.status(), 200);
                raw[end..].to_vec()
            }

            // 1. Module with needs_headers() == false (default accepts_empty_headers() == false)
            //    MUST see identical X-Probe header whether sent in 1 TCP write (sync fast path)
            //    or split across 2 TCP writes (NeedOwnedInput -> async H1 path)!
            let single = exchange_single(
                addr,
                &listener,
                &shared,
                &[b"GET /no HTTP/1.1\r\nHost: localhost\r\nX-Probe: alpha\r\nConnection: close\r\n\r\n"],
            )
            .await;
            let split = exchange_single(
                addr,
                &listener,
                &shared,
                &[
                    b"GET /no HTTP/1.1\r\nHost: localhost\r\n",
                    b"X-Probe: alpha\r\nConnection: close\r\n\r\n",
                ],
            )
            .await;
            assert_eq!(single, b"Head:alpha:3");
            assert_eq!(
                single, split,
                "single-write sync path and split-write slow path must pass identical headers"
            );

            // 2. Module with accepts_empty_headers() == true MUST receive Empty consistently
            //    on 1-write sync path, 2-write split fast path, AND HTTP/1.0 serve_module_slow!
            let empty_single = exchange_single(
                addr,
                &listener,
                &shared,
                &[b"GET /empty HTTP/1.1\r\nHost: localhost\r\nX-Probe: alpha\r\nConnection: close\r\n\r\n"],
            )
            .await;
            let empty_split = exchange_single(
                addr,
                &listener,
                &shared,
                &[
                    b"GET /empty HTTP/1.1\r\nHost: localhost\r\n",
                    b"X-Probe: alpha\r\nConnection: close\r\n\r\n",
                ],
            )
            .await;
            let empty_h10 = exchange_single(
                addr,
                &listener,
                &shared,
                &[b"GET /empty HTTP/1.0\r\nHost: localhost\r\nX-Probe: alpha\r\n\r\n"],
            )
            .await;
            assert_eq!(empty_single, b"Empty:none:0");
            assert_eq!(empty_split, b"Empty:none:0");
            assert_eq!(empty_h10, b"Empty:none:0");
        });
    }

    #[test]
    fn reactor_rebuild_retries_after_backoff_and_recovers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut h1_reactor: Option<crate::h1_reactor::PlainH1Reactor> = None;
            let backoff = Duration::from_millis(25);
            let mut rebuild_at = Some(tokio::time::Instant::now() + backoff);
            let mut timer = Box::pin(tokio::time::sleep_until(tokio::time::Instant::now()));
            let mut timer_armed: Option<tokio::time::Instant> = None;

            // 1. Poll BEFORE backoff elapses: builder must NOT run; timer arms cleanly.
            let mut build_calls = 0usize;
            let more = std::future::poll_fn(|cx| {
                Poll::Ready(super::drive_or_rebuild_h1_reactor(
                    0,
                    &mut h1_reactor,
                    &mut rebuild_at,
                    timer.as_mut(),
                    &mut timer_armed,
                    cx,
                    backoff,
                    || {
                        build_calls += 1;
                        Err(io::Error::other("EMFILE"))
                    },
                ))
            })
            .await;
            assert!(!more);
            assert_eq!(build_calls, 0);
            assert!(h1_reactor.is_none());
            assert!(timer_armed.is_some());

            // 2. Wait for backoff to elapse; simulated rebuild failure schedules another retry.
            tokio::time::sleep(Duration::from_millis(35)).await;
            let more = std::future::poll_fn(|cx| {
                Poll::Ready(super::drive_or_rebuild_h1_reactor(
                    0,
                    &mut h1_reactor,
                    &mut rebuild_at,
                    timer.as_mut(),
                    &mut timer_armed,
                    cx,
                    backoff,
                    || {
                        build_calls += 1;
                        Err(io::Error::other("EMFILE"))
                    },
                ))
            })
            .await;
            assert!(!more);
            assert_eq!(build_calls, 1);
            assert!(h1_reactor.is_none());
            assert!(rebuild_at.is_some());
            assert!(timer_armed.is_some());

            // 3. Immediate poll during second backoff window does not retry early.
            let more = std::future::poll_fn(|cx| {
                Poll::Ready(super::drive_or_rebuild_h1_reactor(
                    0,
                    &mut h1_reactor,
                    &mut rebuild_at,
                    timer.as_mut(),
                    &mut timer_armed,
                    cx,
                    backoff,
                    || {
                        build_calls += 1;
                        crate::h1_reactor::PlainH1Reactor::new()
                    },
                ))
            })
            .await;
            assert!(!more);
            assert_eq!(build_calls, 1);

            // 4. After second backoff window elapses, rebuild succeeds and clears backoff.
            tokio::time::sleep(Duration::from_millis(35)).await;
            let more = std::future::poll_fn(|cx| {
                Poll::Ready(super::drive_or_rebuild_h1_reactor(
                    0,
                    &mut h1_reactor,
                    &mut rebuild_at,
                    timer.as_mut(),
                    &mut timer_armed,
                    cx,
                    backoff,
                    || {
                        build_calls += 1;
                        crate::h1_reactor::PlainH1Reactor::new()
                    },
                ))
            })
            .await;
            assert!(more);
            assert_eq!(build_calls, 2);
            assert!(h1_reactor.is_some());
            assert!(rebuild_at.is_none());
        });
    }

    #[test]
    fn near_rekey_limit_closes_http11_keep_alive_on_fast_and_general_paths() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            struct NearRekeyStream {
                incoming: Vec<u8>,
                read_pos: usize,
                out: Arc<std::sync::Mutex<Vec<u8>>>,
                near_rekey: bool,
            }
            impl ReadReady for NearRekeyStream {
                fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }
            impl AsyncRead for NearRekeyStream {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    if self.read_pos < self.incoming.len() {
                        let avail = &self.incoming[self.read_pos..];
                        let n = avail.len().min(buf.remaining());
                        buf.put_slice(&avail[..n]);
                        self.read_pos += n;
                    }
                    Poll::Ready(Ok(()))
                }
            }
            impl AsyncWrite for NearRekeyStream {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    bytes: &[u8],
                ) -> Poll<io::Result<usize>> {
                    self.out.lock().unwrap().extend_from_slice(bytes);
                    Poll::Ready(Ok(bytes.len()))
                }
                fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }
            impl Stream for NearRekeyStream {
                fn near_rekey_limit(&self) -> bool {
                    self.near_rekey
                }
            }

            let dir =
                std::env::temp_dir().join(format!("caph-server-near-rekey-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("hello.txt"), b"static-ok").unwrap();

            let cfg = format!(
                "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  proxy /ws http://127.0.0.1:1\n  respond /dyn \"dyn-ok\"\n  files {}\n}}\n",
                dir.display()
            );
            let shared =
                Shared::new(caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap()).unwrap();
            let peer: std::net::SocketAddr = "127.0.0.1:44321".parse().unwrap();

            // 1. Warm the static file cache first (near_rekey = false) so the
            //    next request takes the HTTP/1.1 fast static path.
            let warm_out = Arc::new(std::sync::Mutex::new(Vec::new()));
            let warm_stream = NearRekeyStream {
                incoming: b"GET /hello.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                read_pos: 0,
                out: Arc::clone(&warm_out),
                near_rekey: false,
            };
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                warm_stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;

            // 2. Fast static path with near_rekey = true and two pipelined
            //    keep alive requests must answer only the first with
            //    Connection: close and close cleanly.
            let fast_out = Arc::new(std::sync::Mutex::new(Vec::new()));
            let fast_stream = NearRekeyStream {
                incoming: concat!(
                    "GET /hello.txt HTTP/1.1\r\nHost: app.test\r\n\r\n",
                    "GET /hello.txt HTTP/1.1\r\nHost: app.test\r\n\r\n"
                )
                .as_bytes()
                .to_vec(),
                read_pos: 0,
                out: Arc::clone(&fast_out),
                near_rekey: true,
            };
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                fast_stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let fast_wire = String::from_utf8_lossy(&fast_out.lock().unwrap()).into_owned();
            assert_eq!(
                fast_wire.matches("HTTP/1.1 200 OK").count(),
                1,
                "fast static path must close after 1 response when near_rekey_limit: {fast_wire}"
            );
            assert!(
                fast_wire.contains("date: "),
                "response must hit fast static prebuilt head path: {fast_wire}"
            );
            assert!(
                fast_wire
                    .to_ascii_lowercase()
                    .contains("connection: close\r\n"),
                "fast static path must send Connection: close when near_rekey_limit: {fast_wire}"
            );
            assert!(fast_wire.ends_with("static-ok"));

            // 3. General `serve_request` path (`respond /dyn`) with near_rekey = true
            //    and two pipelined keep alive requests must also send
            //    Connection: close and close after 1 response.
            let gen_out = Arc::new(std::sync::Mutex::new(Vec::new()));
            let gen_stream = NearRekeyStream {
                incoming: concat!(
                    "GET /dyn HTTP/1.1\r\nHost: app.test\r\n\r\n",
                    "GET /dyn HTTP/1.1\r\nHost: app.test\r\n\r\n"
                )
                .as_bytes()
                .to_vec(),
                read_pos: 0,
                out: Arc::clone(&gen_out),
                near_rekey: true,
            };
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                gen_stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let gen_wire = String::from_utf8_lossy(&gen_out.lock().unwrap()).into_owned();
            assert_eq!(
                gen_wire.matches("HTTP/1.1 200 OK").count(),
                1,
                "general path must close after 1 response when near_rekey_limit: {gen_wire}"
            );
            assert!(
                gen_wire
                    .to_ascii_lowercase()
                    .contains("connection: close\r\n"),
                "general path must send Connection: close when near_rekey_limit: {gen_wire}"
            );
            assert!(gen_wire.ends_with("dyn-ok"));

            // 4. HTTP/1.1 WebSocket upgrade when near_rekey_limit is declined
            //    with 503 + Connection: close BEFORE dialing upstream (so it
            //    does not open a long lived 101 tunnel or hit upstream 502).
            let ws_out = Arc::new(std::sync::Mutex::new(Vec::new()));
            let ws_stream = NearRekeyStream {
                incoming: concat!(
                    "GET /ws HTTP/1.1\r\n",
                    "Host: app.test\r\n",
                    "Connection: Upgrade\r\n",
                    "Upgrade: websocket\r\n",
                    "Sec-WebSocket-Version: 13\r\n",
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                .as_bytes()
                .to_vec(),
                read_pos: 0,
                out: Arc::clone(&ws_out),
                near_rekey: true,
            };
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                ws_stream,
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let ws_wire = String::from_utf8_lossy(&ws_out.lock().unwrap()).into_owned();
            assert!(
                ws_wire.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "HTTP/1.1 WebSocket upgrade near rekey limit must return 503 before dialing upstream: {ws_wire}"
            );
            assert!(
                ws_wire
                    .to_ascii_lowercase()
                    .contains("connection: close\r\n"),
                "503 WebSocket decline must include Connection: close: {ws_wire}"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn h1_tls_static_chunk_size_boundary_and_send_dispatch() {
        use std::collections::VecDeque;

        use crate::{
            conn::Client,
            downstream::ConnInfo,
            files::{
                FastStaticQuery, FileCacheKey, FileRequest, H1_LARGE_CHUNK, H1_SINGLE_WRITE_LIMIT,
                H1_TLS_SINGLE_WRITE_LIMIT, h1_static_chunk_size, h1_tls_static_chunk_size,
            },
        };

        // 1. Exact boundary checks: plain stays 64 KiB, TLS is 80 KiB -> 32 KiB.
        assert_eq!(h1_static_chunk_size(0), H1_SINGLE_WRITE_LIMIT);
        assert_eq!(
            h1_static_chunk_size(H1_SINGLE_WRITE_LIMIT),
            H1_SINGLE_WRITE_LIMIT
        );
        assert_eq!(
            h1_static_chunk_size(H1_SINGLE_WRITE_LIMIT + 1),
            H1_LARGE_CHUNK
        );

        assert_eq!(h1_tls_static_chunk_size(0), 0);
        assert_eq!(h1_tls_static_chunk_size(735), 735);
        assert_eq!(h1_tls_static_chunk_size(67_294), 67_294);
        assert_eq!(
            h1_tls_static_chunk_size(H1_TLS_SINGLE_WRITE_LIMIT),
            H1_TLS_SINGLE_WRITE_LIMIT
        );
        assert_eq!(
            h1_tls_static_chunk_size(H1_TLS_SINGLE_WRITE_LIMIT + 1),
            H1_LARGE_CHUNK
        );
        assert_eq!(h1_tls_static_chunk_size(256 * 1024), H1_LARGE_CHUNK);

        // 2. Verify `send_h1_fast_static` uses `h1_tls_static_chunk_size` when
        //    `client.info.tls` is true and keeps `h1_static_chunk_size` on plain TCP.
        struct WriteCountStream {
            write_calls: usize,
            written: Vec<u8>,
        }
        impl ReadReady for WriteCountStream {
            fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncRead for WriteCountStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for WriteCountStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.write_calls += 1;
                self.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.write_calls += 1;
                let mut total = 0usize;
                for s in bufs {
                    self.written.extend_from_slice(s);
                    total += s.len();
                }
                Poll::Ready(Ok(total))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for WriteCountStream {
            const NEEDS_FLUSH: bool = false;
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir()
                .join(format!("caph-tls-chunk-boundary-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let vendor_body = vec![b'v'; 67_294];
            let exact_80k = vec![b'e'; H1_TLS_SINGLE_WRITE_LIMIT];
            let over_80k = vec![b'o'; H1_TLS_SINGLE_WRITE_LIMIT + 1];
            std::fs::write(dir.join("vendor.js"), &vendor_body).unwrap();
            std::fs::write(dir.join("exact80k.bin"), &exact_80k).unwrap();
            std::fs::write(dir.join("over80k.bin"), &over_80k).unwrap();

            let cfg = format!(
                "{{\n  access_log off\n}}\nhttp://app.test:8080 {{\n  files {}\n}}\n",
                dir.display()
            );
            let shared =
                Shared::new(caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap()).unwrap();
            let runtime = shared.current();
            let caph_config::Handler::Files(spec) = &runtime.config.sites[0].routes[0].handler
            else {
                panic!("expected Files handler");
            };
            let peer: std::net::SocketAddr = "127.0.0.1:4444".parse().unwrap();
            let key = FileCacheKey {
                instance: runtime.instance,
                generation: runtime.generation,
                site: 0,
                route: 0,
            };

            // Warm cache for all three files via `files::serve`.
            for name in ["/vendor.js", "/exact80k.bin", "/over80k.bin"] {
                let mut warm = Client::new(
                    WriteCountStream {
                        write_calls: 0,
                        written: Vec::new(),
                    },
                    ConnInfo::new(peer, 8080, false, None),
                );
                let raw = format!("GET {name} HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let mut slice = raw.as_bytes();
                warm.buf.read_from(&mut slice).await.unwrap();
                assert!(matches!(
                    warm.try_buffered_head(&caph_http::h1::Limits::default()),
                    Some(crate::conn::HeadRead::Ready)
                ));
                let vars = caph_config::RequestVars {
                    path: name,
                    query: None,
                    host: "app.test",
                    scheme: "http",
                    remote_host: "127.0.0.1",
                };
                crate::files::serve(
                    &mut warm,
                    &FileRequest {
                        spec,
                        path: name.as_bytes(),
                        encoded: name,
                        query: None,
                        rules: &[],
                        vars: &vars,
                        keep_alive: true,
                        idle: Duration::from_secs(5),
                        encode: None,
                        cache_key: Some(key),
                    },
                )
                .await
                .unwrap();
            }

            let now = std::time::Instant::now();
            let mut hits = VecDeque::new();
            for name in [b"/vendor.js".as_slice(), b"/exact80k.bin", b"/over80k.bin"] {
                let hit = crate::files::try_fast_static_hit(
                    &FastStaticQuery {
                        key,
                        path: name,
                        head_only: false,
                        can_stream: true,
                        accept_encoding: None,
                        encode: None,
                        rules: &[],
                    },
                    now,
                )
                .expect("warmed file must hit fast static cache");
                hits.push_back(hit);
            }
            let hit_vendor = hits.pop_front().unwrap();
            let hit_80k = hits.pop_front().unwrap();
            let hit_over_80k = hits.pop_front().unwrap();

            // TLS: 67,294 B (`vendor.js.br` size) and exact 80 KiB both go in ONE vectored write.
            for (label, hit, body) in [
                ("tls-vendor-67294", &hit_vendor, &vendor_body),
                ("tls-exact-80k", &hit_80k, &exact_80k),
            ] {
                let mut c = Client::new(
                    WriteCountStream {
                        write_calls: 0,
                        written: Vec::new(),
                    },
                    ConnInfo::new(peer, 8443, true, Some("app.test".into())),
                );
                let sent = super::send_h1_fast_static(
                    &mut c,
                    hit,
                    &[],
                    false,
                    true,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(sent, body.len() as u64);
                assert_eq!(
                    c.stream.write_calls, 1,
                    "{label} must write in one vectored call"
                );
                assert!(c.stream.written.ends_with(body));
            }

            // TLS: 80 KiB + 1 splits into 32 KiB chunks (3 writes: head+32K, 32K, 16K+1).
            let mut c_over = Client::new(
                WriteCountStream {
                    write_calls: 0,
                    written: Vec::new(),
                },
                ConnInfo::new(peer, 8443, true, Some("app.test".into())),
            );
            let sent = super::send_h1_fast_static(
                &mut c_over,
                &hit_over_80k,
                &[],
                false,
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, over_80k.len() as u64);
            assert_eq!(
                c_over.stream.write_calls, 3,
                "80 KiB + 1 over TLS must stream in 32 KiB chunks"
            );
            assert!(c_over.stream.written.ends_with(&over_80k));

            // Plain HTTP/1.1: 67,294 B (> 64 KiB) keeps 32 KiB chunking untouched.
            let mut c_plain = Client::new(
                WriteCountStream {
                    write_calls: 0,
                    written: Vec::new(),
                },
                ConnInfo::new(peer, 8080, false, None),
            );
            let sent = super::send_h1_fast_static(
                &mut c_plain,
                &hit_vendor,
                &[],
                false,
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, vendor_body.len() as u64);
            assert_eq!(
                c_plain.stream.write_calls, 3,
                "plain HTTP/1.1 67,294 B must keep 64 KiB -> 32 KiB chunking"
            );
            assert!(c_plain.stream.written.ends_with(&vendor_body));

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn h1_tls_unwraps_buffered_server_tls_with_96k_limit_and_serves_end_to_end() {
        use caph_codec::base64::pem;
        use caph_http::{
            h1::{Limits, ResponseHead},
            io::{read_buf, write_all},
        };
        use rustls::{
            RootCertStore,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };
        use tokio::net::{TcpListener, TcpStream};

        use crate::{
            listeners::Listeners,
            module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
            workers::Workers,
        };

        struct SizedJsonModule;
        impl Module for SizedJsonModule {
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                let len = req
                    .query
                    .strip_prefix(b"n=")
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(4096);
                resp.set_status(200);
                resp.set_content_type(b"application/json");
                resp.push_header(b"X-Json-Len", len.to_string().as_bytes());
                resp.body_mut().resize(len, b'j');
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let issued =
                caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[])
                    .unwrap();
            let cert_key = caph_tls::store::certified_key(
                vec![CertificateDer::from(issued.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_pkcs8.clone())),
            )
            .unwrap();
            let mut certs = caph_tls::Certs::default();
            certs.insert("localhost", cert_key);
            let store = Arc::new(caph_tls::CertStore::new());
            store.replace_files(certs);
            let srv_cfg = caph_tls::config::server_config(store, &[b"h2", b"http/1.1"]).unwrap();

            let mut roots_no_alpn = RootCertStore::empty();
            roots_no_alpn
                .add(CertificateDer::from(issued.cert_der.clone()))
                .unwrap();
            let cli_no_alpn = caph_tls::config::client_config(roots_no_alpn, &[]).unwrap();

            let mut roots_h1 = RootCertStore::empty();
            roots_h1
                .add(CertificateDer::from(issued.cert_der.clone()))
                .unwrap();
            let cli_h1 = caph_tls::config::client_config(roots_h1, &[b"http/1.1"]).unwrap();

            // 1. Direct `accept_tcp_with_prefix` on both no-ALPN (wrk-style) and
            //    `http/1.1` ALPN clients unwraps to concrete `ServerTls<TcpStream>`
            //    and honors `H1_TLS_BUFFER_LIMIT` (96 KiB) for a full 80 KiB stage.
            for cli_cfg in [Arc::clone(&cli_no_alpn), Arc::clone(&cli_h1)] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let payload_80k = vec![0x5a_u8; 80 * 1024];
                let expected_len = payload_80k.len();
                let cli_task = tokio::spawn(async move {
                    let tcp = TcpStream::connect(addr).await.unwrap();
                    let mut tls = caph_tls::connect(
                        tcp,
                        cli_cfg,
                        ServerName::try_from("localhost").unwrap(),
                    )
                    .await
                    .unwrap();
                    let mut got = Vec::with_capacity(expected_len);
                    while got.len() < expected_len {
                        let n = read_buf(&mut tls, &mut got).await.unwrap();
                        assert!(n > 0);
                    }
                    got
                });
                let (mut srv_tcp, _) = listener.accept().await.unwrap();
                let mut prefix = Vec::new();
                while super::stage1_client_hello_status(&prefix) == super::Stage1Need::More {
                    let n = read_buf(&mut srv_tcp, &mut prefix).await.unwrap();
                    assert!(n > 0);
                }
                let tls = caph_tls::accept_tcp_with_prefix(srv_tcp, &prefix, Arc::clone(&srv_cfg))
                    .await
                    .unwrap();
                assert_ne!(tls.alpn_protocol(), Some(b"h2".as_slice()));
                let mut buffered: caph_tls::ServerTls<TcpStream> = tls
                    .into_buffered()
                    .ok()
                    .expect("non-h2 ClientHello must unwrap directly to buffered ServerTls");
                buffered.set_buffer_limit(Some(super::H1_TLS_BUFFER_LIMIT));
                let staged = buffered
                    .stage_write_vectored(&[io::IoSlice::new(&payload_80k)])
                    .unwrap();
                assert_eq!(
                    staged,
                    80 * 1024,
                    "96 KiB ServerTls buffer limit must accept full 80 KiB static payload in one shot"
                );
                caph_http::io::flush(&mut buffered).await.unwrap();
                let got = cli_task.await.unwrap();
                assert_eq!(got, payload_80k);
            }

            // 2. End-to-end `handshake_then_serve` through `Listeners`: serve
            //    67,294 B static asset, 80 KiB + 1 static asset, and json-tls
            //    module responses (<= 16 KiB coalesced & > 16 KiB inline vectored)
            //    over keep-alive TLS, then reload config across an idle wait.
            let dir = std::env::temp_dir().join(format!(
                "caph-server-h1-tls-e2e-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
            std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
            let vendor_bytes = vec![b'V'; 67_294];
            let big_bytes = vec![b'B'; 80 * 1024 + 1];
            std::fs::write(dir.join("vendor.js"), &vendor_bytes).unwrap();
            std::fs::write(dir.join("big.bin"), &big_bytes).unwrap();

            let tls_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let http_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();

            let make_cfg = |gen_header: &str| {
                caph_config::load_str(
                    "Caphfile",
                    &format!(
                        "{{\n  access_log off\n  http_port {http_port}\n  max_connections_per_ip off\n}}\n\
                         https://localhost:{tls_port} {{\n  \
                           tls {}/cert.pem {}/key.pem\n  \
                           header X-Gen \"{gen_header}\"\n  \
                           module /json sized_json\n  \
                           files {}\n\
                         }}\n",
                        dir.display(),
                        dir.display(),
                        dir.display()
                    ),
                    &|_| None,
                )
                .unwrap()
            };
            let mut reg = ModuleRegistry::new();
            reg.register("sized_json", Arc::new(SizedJsonModule));
            let shared = Shared::new_with_modules(make_cfg("gen1"), reg).unwrap();
            let workers = Arc::new(Workers::start(1).unwrap());
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let tcp = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let mut client = caph_tls::connect(
                tcp,
                cli_no_alpn,
                ServerName::try_from("localhost").unwrap(),
            )
            .await
            .unwrap();

            async fn read_resp(
                client: &mut caph_tls::ClientTls<TcpStream>,
                rx: &mut Vec<u8>,
            ) -> (ResponseHead, Vec<u8>) {
                let mut head = ResponseHead::new();
                let consumed = loop {
                    if let Some(n) = head.parse(rx, &Limits::default()).unwrap() {
                        break n;
                    }
                    let n = read_buf(client, rx).await.unwrap();
                    assert!(n > 0, "unexpected TLS EOF");
                };
                rx.drain(..consumed);
                let cl = head.content_length().unwrap() as usize;
                while rx.len() < cl {
                    let n = read_buf(client, rx).await.unwrap();
                    assert!(n > 0);
                }
                let body: Vec<u8> = rx.drain(..cl).collect();
                (head, body)
            }
            let mut rx = Vec::new();

            // Warm & hit 67,294 B static file, 80 KiB + 1 static file, and
            // 6 KiB (coalesced) + 20 KiB (inline vectored) JSON module responses.
            for (req, expected_body) in [
                ("GET /vendor.js HTTP/1.1\r\nHost: localhost\r\n\r\n", &vendor_bytes),
                ("GET /vendor.js HTTP/1.1\r\nHost: localhost\r\n\r\n", &vendor_bytes),
                ("GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n", &big_bytes),
                ("GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n", &big_bytes),
            ] {
                write_all(&mut client, req.as_bytes()).await.unwrap();
                let (head, body) = read_resp(&mut client, &mut rx).await;
                assert_eq!(head.status(), 200);
                assert_eq!(head.header(b"x-gen"), Some(b"gen1".as_slice()));
                assert_eq!(&body, expected_body);
            }
            for size in [6 * 1024usize, 16 * 1024, 20 * 1024] {
                let req = format!("GET /json?n={size} HTTP/1.1\r\nHost: localhost\r\n\r\n");
                write_all(&mut client, req.as_bytes()).await.unwrap();
                let (head, body) = read_resp(&mut client, &mut rx).await;
                assert_eq!(head.status(), 200);
                assert_eq!(head.header(b"x-gen"), Some(b"gen1".as_slice()));
                assert_eq!(
                    head.header(b"x-json-len"),
                    Some(size.to_string().as_bytes())
                );
                assert_eq!(body.len(), size);
                assert!(body.iter().all(|&b| b == b'j'));
            }

            // Reload config while the TLS connection sits idle in `read_head`;
            // the very next request must observe `gen2`.
            tokio::time::sleep(Duration::from_millis(20)).await;
            shared.reload(make_cfg("gen2")).unwrap();
            write_all(
                &mut client,
                b"GET /json?n=512 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let (head, body) = read_resp(&mut client, &mut rx).await;
            assert_eq!(head.status(), 200);
            assert_eq!(
                head.header(b"x-gen"),
                Some(b"gen2".as_slice()),
                "reload across idle TLS read_head must refresh runtime generation"
            );
            assert_eq!(body.len(), 512);

            drop(client);
            listeners.stop_all();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn h1_fast_module_tls_coalesce_16k_inline_vectored_parity_and_static_batch_reuse() {
        use caph_http::h1::{Limits, ResponseHead};

        use crate::module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse};

        struct JsonParityModule;
        impl Module for JsonParityModule {
            fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                if req.path == b"/no-content" {
                    resp.set_status(204);
                    resp.body_mut().extend_from_slice(b"must-be-suppressed");
                    return;
                }
                if req.path == b"/reset-content" {
                    resp.set_status(205);
                    resp.body_mut().extend_from_slice(b"must-be-suppressed");
                    return;
                }
                let len = req
                    .query
                    .strip_prefix(b"n=")
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(512);
                resp.set_status(200);
                resp.set_content_type(b"application/json");
                resp.push_header(b"X-Payload-Len", len.to_string().as_bytes());
                resp.body_mut().reserve(len);
                for i in 0..len {
                    resp.body_mut().push(b'a' + (i % 26) as u8);
                }
            }
        }

        #[derive(Default)]
        struct WriteTelemetry {
            wire: Vec<u8>,
            scalar_writes: usize,
            vectored_writes: usize,
            flush_calls: usize,
        }

        struct TelemetryStream<const FLUSH: bool> {
            incoming: Vec<u8>,
            read_pos: usize,
            telemetry: Arc<std::sync::Mutex<WriteTelemetry>>,
        }
        impl<const FLUSH: bool> ReadReady for TelemetryStream<FLUSH> {
            fn poll_read_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl<const FLUSH: bool> AsyncRead for TelemetryStream<FLUSH> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.read_pos < self.incoming.len() {
                    let avail = &self.incoming[self.read_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.read_pos += n;
                }
                Poll::Ready(Ok(()))
            }
        }
        impl<const FLUSH: bool> AsyncWrite for TelemetryStream<FLUSH> {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut t = self.telemetry.lock().unwrap();
                t.scalar_writes += 1;
                t.wire.extend_from_slice(bytes);
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut t = self.telemetry.lock().unwrap();
                t.vectored_writes += 1;
                let mut total = 0usize;
                for s in bufs {
                    t.wire.extend_from_slice(s);
                    total += s.len();
                }
                Poll::Ready(Ok(total))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.telemetry.lock().unwrap().flush_calls += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl<const FLUSH: bool> Stream for TelemetryStream<FLUSH> {
            const NEEDS_FLUSH: bool = FLUSH;

            fn is_flushed(&self) -> bool {
                true
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        struct ParsedResp {
            status: u16,
            x_len: Option<String>,
            cl: Option<u64>,
            close: bool,
            body: Vec<u8>,
        }

        let parse_all_responses = |mut raw: Vec<u8>, methods: &[&str]| -> Vec<ParsedResp> {
            let mut out = Vec::new();
            for &method in methods {
                let mut head = ResponseHead::new();
                let consumed = head
                    .parse(&raw, &Limits::default())
                    .unwrap()
                    .expect("complete response head");
                raw.drain(..consumed);
                let status = head.status();
                let x_len = head
                    .header(b"x-payload-len")
                    .map(|v| String::from_utf8_lossy(v).into_owned());
                let cl = head.content_length();
                let has_close = head
                    .header(b"connection")
                    .is_some_and(|v| v.eq_ignore_ascii_case(b"close"));
                let body_len = if method == "HEAD" || matches!(status, 204 | 304) {
                    0
                } else {
                    cl.unwrap_or(0) as usize
                };
                assert!(
                    raw.len() >= body_len,
                    "truncated body for status={status}, expected {body_len}, remaining {}",
                    raw.len()
                );
                let body: Vec<u8> = raw.drain(..body_len).collect();
                out.push(ParsedResp {
                    status,
                    x_len,
                    cl,
                    close: has_close,
                    body,
                });
            }
            assert!(
                raw.is_empty(),
                "unexpected trailing wire bytes: {}",
                raw.len()
            );
            out
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir()
                .join(format!("caph-server-tls-mod-parity-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("static.txt"), b"hello-static-tls").unwrap();

            let mut reg = ModuleRegistry::new();
            reg.register("json_mod", Arc::new(JsonParityModule));
            let cfg = format!(
                "{{\n  access_log off\n}}\n\
                 http://app.test:8080 {{\n  \
                   header X-Site \"parity\"\n  \
                   module /json json_mod\n  \
                   module /no-content json_mod\n  \
                   module /reset-content json_mod\n  \
                   files {}\n\
                 }}\n",
                dir.display()
            );
            let shared = Shared::new_with_modules(
                caph_config::load_str("Caphfile", &cfg, &|_| None).unwrap(),
                reg,
            )
            .unwrap();
            let peer: std::net::SocketAddr = "127.0.0.1:45678".parse().unwrap();

            // 1. <= 16 KiB on TLS (`NEEDS_FLUSH = true`) coalesces into single scalar
            //    write (`vectored_writes == 0`, `flush_calls == 0` when drained).
            let tls_coalesce_reqs = concat!(
                "GET /json?n=512 HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /json?n=4096 HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /json?n=16384 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
                "GET /json?n=1 HTTP/1.1\r\nHost: app.test\r\n\r\n"
            );
            let tls_coal_tel = Arc::new(std::sync::Mutex::new(WriteTelemetry::default()));
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                TelemetryStream::<true> {
                    incoming: tls_coalesce_reqs.as_bytes().to_vec(),
                    read_pos: 0,
                    telemetry: Arc::clone(&tls_coal_tel),
                },
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let tls_coal_wire = {
                let t = tls_coal_tel.lock().unwrap();
                assert_eq!(
                    t.scalar_writes, 3,
                    "512 B, 4 KiB, and 16 KiB over TLS must each emit one scalar write"
                );
                assert_eq!(
                    t.vectored_writes, 0,
                    "<= 16 KiB TLS responses must coalesce without vectored writes"
                );
                assert_eq!(
                    t.flush_calls, 0,
                    "drained TLS stream must skip redundant flush"
                );
                t.wire.clone()
            };
            let tls_coal_parsed = parse_all_responses(tls_coal_wire, &["GET", "GET", "GET"]);
            assert_eq!(tls_coal_parsed[0].cl, Some(512));
            assert!(!tls_coal_parsed[0].close);
            assert_eq!(tls_coal_parsed[1].cl, Some(4096));
            assert!(!tls_coal_parsed[1].close);
            assert_eq!(tls_coal_parsed[2].cl, Some(16_384));
            assert!(
                tls_coal_parsed[2].close,
                "Connection: close must close cleanly before 4th pipelined request"
            );

            // 2. Plain TCP (`NEEDS_FLUSH = false`) keeps `H1_COALESCE_BODY_MAX = 1024`:
            //    512 B is scalar, while 4 KiB and 16 KiB use inline `Vectored` with
            //    byte-for-byte identical response content.
            let plain_tel = Arc::new(std::sync::Mutex::new(WriteTelemetry::default()));
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                TelemetryStream::<false> {
                    incoming: tls_coalesce_reqs.as_bytes().to_vec(),
                    read_pos: 0,
                    telemetry: Arc::clone(&plain_tel),
                },
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let plain_wire = {
                let t = plain_tel.lock().unwrap();
                assert_eq!(t.scalar_writes, 1, "plain TCP coalesces only <= 1024 B");
                assert_eq!(
                    t.vectored_writes, 2,
                    "plain TCP 4 KiB and 16 KiB stay on inline Vectored path"
                );
                t.wire.clone()
            };
            let plain_parsed = parse_all_responses(plain_wire, &["GET", "GET", "GET"]);
            assert_eq!(
                tls_coal_parsed, plain_parsed,
                "TLS coalesced and plain vectored module responses must have exact parity"
            );

            // 3. > 16 KiB over TLS takes inline `Vectored`, plus HEAD / 204 / 205
            //    suppression and keep-alive + Connection: close parity.
            let tls_vec_reqs = concat!(
                "GET /json?n=16385 HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "HEAD /json?n=20000 HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /no-content HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /reset-content HTTP/1.1\r\nHost: app.test\r\n\r\n",
                "GET /json?n=32768 HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
            );
            let tls_vec_tel = Arc::new(std::sync::Mutex::new(WriteTelemetry::default()));
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                TelemetryStream::<true> {
                    incoming: tls_vec_reqs.as_bytes().to_vec(),
                    read_pos: 0,
                    telemetry: Arc::clone(&tls_vec_tel),
                },
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let tls_vec_wire = {
                let t = tls_vec_tel.lock().unwrap();
                assert_eq!(
                    t.vectored_writes, 2,
                    "16,385 B and 32,768 B over TLS must use inline Vectored"
                );
                assert_eq!(
                    t.scalar_writes, 3,
                    "HEAD, 204, and 205 suppress body and emit scalar Contiguous"
                );
                t.wire.clone()
            };
            let tls_vec_parsed =
                parse_all_responses(tls_vec_wire, &["GET", "HEAD", "GET", "GET", "GET"]);
            assert_eq!(tls_vec_parsed[0].status, 200);
            assert_eq!(tls_vec_parsed[0].x_len.as_deref(), Some("16385"));
            assert_eq!(tls_vec_parsed[0].body.len(), 16_385);
            assert_eq!(tls_vec_parsed[1].status, 200);
            assert_eq!(tls_vec_parsed[1].cl, Some(20_000));
            assert!(tls_vec_parsed[1].body.is_empty());
            assert_eq!(tls_vec_parsed[2].status, 204);
            assert_eq!(tls_vec_parsed[2].cl, None);
            assert!(tls_vec_parsed[2].body.is_empty());
            assert_eq!(tls_vec_parsed[3].status, 205);
            assert_eq!(tls_vec_parsed[3].cl, Some(0));
            assert!(tls_vec_parsed[3].body.is_empty());
            assert_eq!(tls_vec_parsed[4].status, 200);
            assert_eq!(tls_vec_parsed[4].body.len(), 32_768);
            assert!(tls_vec_parsed[4].close);

            // 4. Pipelined non-yielding static GET hits (> MAX_BATCH_REUSE = 16)
            //    keep serving cleanly while clearing `batch_now` on static writes.
            let warm_tel = Arc::new(std::sync::Mutex::new(WriteTelemetry::default()));
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                TelemetryStream::<true> {
                    incoming:
                        b"GET /static.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"
                            .to_vec(),
                    read_pos: 0,
                    telemetry: Arc::clone(&warm_tel),
                },
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;

            let mut static_pipe = String::new();
            for _ in 0..20 {
                static_pipe.push_str("GET /static.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
            }
            static_pipe.push_str(
                "GET /static.txt HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            );
            let methods = vec!["GET"; 21];
            let static_tel = Arc::new(std::sync::Mutex::new(WriteTelemetry::default()));
            serve_connection_with_shutdown(
                Arc::clone(&shared),
                TelemetryStream::<true> {
                    incoming: static_pipe.as_bytes().to_vec(),
                    read_pos: 0,
                    telemetry: Arc::clone(&static_tel),
                },
                peer,
                8080,
                8080,
                false,
                None,
                None,
                ConnGuard::new(Arc::clone(&shared)),
                SHUTDOWN_TIMEOUT,
            )
            .await;
            let static_wire = static_tel.lock().unwrap().wire.clone();
            let static_parsed = parse_all_responses(static_wire, &methods);
            assert_eq!(static_parsed.len(), 21);
            for (i, r) in static_parsed.iter().enumerate() {
                assert_eq!(r.status, 200);
                assert_eq!(r.body.as_slice(), b"hello-static-tls");
                assert_eq!(r.close, i == 20);
            }

            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
