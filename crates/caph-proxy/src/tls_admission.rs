//! Two-stage per-worker admission control for TLS handshakes.
//!
//! One `Arc<TlsAdmission>` is instantiated per worker thread (never global
//! across workers) and shared across all TLS listeners running on that worker,
//! or across fallback `accept_on` listeners sharing the same non-worker
//! runtime.
//!
//! Stage 1 (`pending`, cap [`TLS_PENDING_MAX`]) bounds accepted TCP sockets
//! that have not yet finished a TLS handshake, including silent sockets and
//! incomplete `ClientHello` records read before allocating `rustls` state.
//!
//! Stage 2 (`handshakes`, cap [`TLS_HANDSHAKE_MAX`]) bounds concurrent active
//! `rustls::ServerConnection` handshakes only after a complete `ClientHello`
//! record (or a non-handshake prefix for fast fail) has arrived, capping both
//! handshake CPU queue depth and active rustls state memory.
//!
//! Both permits drop before ALPN dispatch to HTTP/2 or HTTP/1.1, so
//! established connections hold zero TLS admission permits.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_obs::trace::{Blame, anomaly};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::admission::Client;

/// Maximum accepted unfinished TLS sockets per worker (first-byte peek,
/// active-slot wait, and in-progress handshake combined).
pub const TLS_PENDING_MAX: usize = 256;

/// Maximum concurrent active TLS handshakes (`rustls::ServerConnection`) per
/// worker. Bounds runnable crypto CPU queue and active rustls memory while
/// preserving headroom above normal TLS benchmark concurrency.
pub const TLS_HANDSHAKE_MAX: usize = 128;

/// Maximum aggregate TLS sockets accepted in a single worker root poll tick
/// (or fallback `accept_on` tick), keeping global `ACCEPT_BATCH = 64` intact
/// so plain HTTP listeners on the same worker are never starved.
pub const TLS_ACCEPT_QUANTUM: usize = 16;

/// Maximum concurrent unfinished TLS sockets (Stage 1 `pending`) allowed per
/// client key (IPv4 or IPv6 `/64`) on a single worker under local pending
/// pressure (`in_flight_pending >= pending_limit / 2`), capping each client at
/// 12.5% of `TLS_PENDING_MAX`.
pub const TLS_CLIENT_PENDING_MAX: usize = 32;

/// Calm-mode Stage 1 `pending` burst cap per client key when local pending
/// occupancy is below half of `pending_limit`, allowing legitimate parallel
/// bursts (such as `curl --parallel --parallel-max 40 --parallel-immediate`)
/// while still capping any single client at 25% of `TLS_PENDING_MAX`.
pub const TLS_CLIENT_PENDING_BURST_MAX: usize = 64;

/// Maximum concurrent active TLS handshakes (Stage 2 `handshakes`) allowed per
/// client key (IPv4 or IPv6 `/64`) on a single worker when per-client limits
/// are enabled (`maxConnectionsPerClient != off`). Excess concurrent
/// handshakes from the same client pace on a per-client semaphore under the
/// single `readHeader` deadline without consuming worker-wide handshake slots
/// or stalling other clients.
pub const TLS_CLIENT_HANDSHAKE_MAX: usize = 16;

/// Tightened Stage 1 `ClientHello` deadline applied when a worker's local
/// pending occupancy reaches half of `pending_limit`, clearing silent and
/// partial-byte sockets promptly under flood while restoring the remaining
/// `readHeader` budget only after a complete `ClientHello` arrives.
pub const TLS_PRESSURE_CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(2);

/// Per-client TLS fairness limits derived from `maxConnectionsPerClient`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsClientQuota {
    pub client: Client,
    pub pending_burst_max: usize,
    pub pending_pressure_max: usize,
    pub handshake_max: usize,
}

impl TlsClientQuota {
    /// Derives per-client TLS pending and handshake quotas from the active
    /// `max_connections_per_ip` setting. Returns `None` when per-client limits
    /// are disabled (`maxConnectionsPerClient off`) or the peer is a trusted
    /// proxy, keeping benchmark and trusted-proxy paths completely lock-free.
    #[inline]
    pub fn from_per_client_limit(
        peer: IpAddr,
        max_per_ip: Option<u32>,
        exempt: bool,
    ) -> Option<Self> {
        if exempt {
            return None;
        }
        let limit = max_per_ip? as usize;
        Some(Self {
            client: Client::of(peer),
            pending_burst_max: limit.min(TLS_CLIENT_PENDING_BURST_MAX),
            pending_pressure_max: limit.min(TLS_CLIENT_PENDING_MAX),
            handshake_max: limit.min(TLS_CLIENT_HANDSHAKE_MAX),
        })
    }
}

/// Reason why acquiring a Stage 1 pending permit for a client was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsPendingReject {
    WorkerFull,
    ClientQuota,
}

#[derive(Debug, Default)]
struct ClientTlsCounts {
    pending: u32,
    handshakes: u32,
    handshake_sem: Option<(usize, Arc<Semaphore>)>,
}

impl ClientTlsCounts {
    fn is_idle(&self) -> bool {
        self.pending == 0
            && self.handshakes == 0
            && self
                .handshake_sem
                .as_ref()
                .is_none_or(|(_, sem)| Arc::strong_count(sem) == 1)
    }
}

#[derive(Clone, Copy)]
enum ClientRefusalKind {
    Pending = 0,
    Handshake = 1,
}

struct ClientQuotaState {
    counts: Mutex<HashMap<Client, ClientTlsCounts>>,
    refused: [AtomicU64; 2],
    /// Milliseconds since `epoch` of the last reported anomaly per kind.
    reported: [AtomicU64; 2],
    epoch: Instant,
}

impl fmt::Debug for ClientQuotaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientQuotaState")
            .field("tracked_clients", &self.tracked_clients())
            .field(
                "refused_pending",
                &self.refused[ClientRefusalKind::Pending as usize].load(Ordering::Relaxed),
            )
            .field(
                "refused_handshakes",
                &self.refused[ClientRefusalKind::Handshake as usize].load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ClientQuotaState {
    fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            refused: Default::default(),
            reported: Default::default(),
            epoch: Instant::now(),
        }
    }

    fn try_claim_pending(&self, client: Client, max: usize) -> bool {
        if max == 0 {
            return false;
        }
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        let entry = counts.entry(client).or_default();
        if (entry.pending as usize) < max {
            entry.pending += 1;
            true
        } else {
            if entry.is_idle() {
                counts.remove(&client);
            }
            false
        }
    }

    fn release_pending(&self, client: Client) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = counts.get_mut(&client) {
            debug_assert!(entry.pending > 0, "TLS client pending count underflow");
            entry.pending = entry.pending.saturating_sub(1);
            if entry.is_idle() {
                counts.remove(&client);
            }
        }
    }

    fn handshake_semaphore(&self, client: Client, max: usize) -> Arc<Semaphore> {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        let entry = counts.entry(client).or_default();
        match &mut entry.handshake_sem {
            Some((cap, sem)) if *cap == max => Arc::clone(sem),
            slot => {
                let sem = Arc::new(Semaphore::new(max));
                *slot = Some((max, Arc::clone(&sem)));
                sem
            }
        }
    }

    fn increment_active_handshake(&self, client: Client) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        counts.entry(client).or_default().handshakes += 1;
    }

    fn release_handshake(&self, client: Client) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = counts.get_mut(&client) {
            debug_assert!(entry.handshakes > 0, "TLS client handshake count underflow");
            entry.handshakes = entry.handshakes.saturating_sub(1);
            if entry.is_idle() {
                counts.remove(&client);
            }
        }
    }

    fn cleanup_if_idle(&self, client: Client) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if counts.get(&client).is_some_and(ClientTlsCounts::is_idle) {
            counts.remove(&client);
        }
    }

    fn client_pending(&self, client: Client) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&client)
            .map_or(0, |c| c.pending as usize)
    }

    fn client_handshakes(&self, client: Client) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&client)
            .map_or(0, |c| c.handshakes as usize)
    }

    fn tracked_clients(&self) -> usize {
        self.counts.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    #[cold]
    #[inline(never)]
    fn record_refusal(&self, kind: ClientRefusalKind, client: Client, cap: usize) {
        let idx = kind as usize;
        let refused = self.refused[idx].fetch_add(1, Ordering::Relaxed) + 1;
        let now = self.epoch.elapsed().as_millis() as u64;
        let last = &self.reported[idx];
        let previous = last.load(Ordering::Relaxed);
        if (previous != 0 && now.saturating_sub(previous) < 1000)
            || last
                .compare_exchange(previous, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        match kind {
            ClientRefusalKind::Pending => anomaly(
                Blame::Peer,
                "tls admission refused: per client pending quota reached",
                &format!("{client} reached {cap} pending TLS sockets; {refused} refused"),
                None,
            ),
            ClientRefusalKind::Handshake => anomaly(
                Blame::Peer,
                "tls admission timed out: per client handshake quota reached",
                &format!("{client} reached {cap} active TLS handshakes; {refused} timed out"),
                None,
            ),
        }
    }
}

struct CleanupClientOnDrop {
    state: Arc<ClientQuotaState>,
    client: Client,
}

impl Drop for CleanupClientOnDrop {
    fn drop(&mut self) {
        self.state.cleanup_if_idle(self.client);
    }
}

#[derive(Debug)]
struct ClientPendingGuard {
    state: Arc<ClientQuotaState>,
    client: Client,
    handshake_max: usize,
}

impl Drop for ClientPendingGuard {
    fn drop(&mut self) {
        self.state.release_pending(self.client);
    }
}

/// Linear RAII guard representing one per-client active TLS handshake slot in
/// Stage 2. Dropping it releases both the per-client semaphore permit and the
/// active count immediately on completion, EOF, timeout, cancellation, or unwind.
#[derive(Debug)]
pub struct TlsClientHandshakeGuard {
    _permit: Option<OwnedSemaphorePermit>,
    state: Arc<ClientQuotaState>,
    client: Client,
}

impl Drop for TlsClientHandshakeGuard {
    fn drop(&mut self) {
        // Release the OwnedSemaphorePermit BEFORE checking map cleanup so
        // `Arc::strong_count` reflects release immediately.
        drop(self._permit.take());
        self.state.release_handshake(self.client);
    }
}

/// Lock-free peer TLS capacity notifier with Dekker `SeqCst` ordering so
/// capacity releases never lose a wakeup to a stale pre-release snapshot.
///
/// - Unsaturated fast path (`waiters == 0`): one `SeqCst` fence + atomic load,
///   zero locks and zero `notify_waiters()` calls.
/// - Saturated path (`waiters > 0`): every TLS pending permit release and
///   handoff channel drain calls `notify_waiters()` AFTER releasing capacity.
#[derive(Debug)]
pub(crate) struct PeerTlsNotifier {
    notify: Arc<Notify>,
    waiters: AtomicUsize,
}

/// Creates and polls a fresh `OwnedNotified` until one is genuinely `Pending`
/// (registered in `Notify`'s wait queue). If concurrent `notify_waiters()`
/// calls complete fresh futures between creation and first poll, retries twice
/// and schedules an explicit repoll via `cx.waker().wake_by_ref()` if even the
/// third completes immediately, guaranteeing bounded O(1) arming with zero
/// unarmed parks.
fn arm_pending(
    notify: &Arc<Notify>,
    cx: &mut Context<'_>,
) -> Pin<Box<tokio::sync::futures::OwnedNotified>> {
    for _ in 0..2 {
        let mut notified = Box::pin(Arc::clone(notify).notified_owned());
        if notified.as_mut().poll(cx).is_pending() {
            return notified;
        }
    }
    let mut notified = Box::pin(Arc::clone(notify).notified_owned());
    if notified.as_mut().poll(cx).is_ready() {
        cx.waker().wake_by_ref();
    }
    notified
}

impl PeerTlsNotifier {
    pub(crate) fn new() -> Self {
        Self {
            notify: Arc::new(Notify::new()),
            waiters: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn notify_capacity_released(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::Acquire) > 0 {
            self.notify.notify_waiters();
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn waiter_count(&self) -> usize {
        self.waiters.load(Ordering::Acquire)
    }

    /// Registers `cx.waker()` in `notify`'s wait queue via a genuinely
    /// `Pending` future and increments `waiters` with `SeqCst` BEFORE the
    /// caller rechecks peer capacity.
    pub(crate) fn register_waiter(self: &Arc<Self>, cx: &mut Context<'_>) -> PeerTlsWaiter {
        let notified = arm_pending(&self.notify, cx);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        PeerTlsWaiter {
            notifier: Arc::clone(self),
            notified,
        }
    }
}

/// Linear RAII registration for a paused worker accept root awaiting peer TLS
/// or handoff capacity recovery.
pub(crate) struct PeerTlsWaiter {
    notifier: Arc<PeerTlsNotifier>,
    notified: Pin<Box<tokio::sync::futures::OwnedNotified>>,
}

impl PeerTlsWaiter {
    /// Ensures `cx.waker()` is armed on a genuinely `Pending` notification
    /// future, ordered with `SeqCst` before the caller's peer capacity recheck.
    pub(crate) fn poll_arm(&mut self, cx: &mut Context<'_>) {
        if self.notified.as_mut().poll(cx).is_ready() {
            self.notified = arm_pending(&self.notifier.notify, cx);
            std::sync::atomic::fence(Ordering::SeqCst);
        }
    }
}

impl Drop for PeerTlsWaiter {
    #[inline]
    fn drop(&mut self) {
        let prev = self.notifier.waiters.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "PeerTlsWaiter underflowed waiters");
    }
}

/// Linear RAII permit representing one accepted, unfinished TLS connection in
/// Stage 1 (`pending`). Dropping it releases both the worker semaphore permit
/// and any bound per-client Stage 1 count immediately, and notifies any parked
/// peer accept roots AFTER the permit is returned to the semaphore.
#[derive(Debug)]
pub struct TlsPendingPermit {
    permit: Option<OwnedSemaphorePermit>,
    peer_notify: Arc<OnceLock<Arc<PeerTlsNotifier>>>,
    client_guard: Option<ClientPendingGuard>,
}

impl Drop for TlsPendingPermit {
    #[inline]
    fn drop(&mut self) {
        drop(self.permit.take());
        if let Some(notifier) = self.peer_notify.get() {
            notifier.notify_capacity_released();
        }
    }
}

impl TlsPendingPermit {
    /// Returns the bound client key and per-client active handshake cap when
    /// per-client TLS fairness is enabled for this connection.
    #[inline]
    pub(crate) fn client_handshake_quota(&self) -> Option<(Client, usize)> {
        self.client_guard
            .as_ref()
            .map(|g| (g.client, g.handshake_max))
    }
}

/// Linear RAII permit representing one active TLS handshake in Stage 2
/// (`handshakes`). Acquired only after Stage 1 observes at least one client
/// byte, and dropped before ALPN dispatch.
#[derive(Debug)]
pub struct TlsHandshakePermit {
    _permit: OwnedSemaphorePermit,
}

/// Per-worker two-stage TLS admission controller.
pub struct TlsAdmission {
    pending: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    pending_limit: usize,
    handshake_limit: usize,
    clients: Arc<ClientQuotaState>,
    /// Milliseconds since `clients.epoch` when local pending occupancy last
    /// reached `>= pending_limit / 2` (`0` if pressure has never occurred).
    last_pressure_ms: AtomicU64,
    /// Optional shared notifier attached by `WorkerBalance` to wake paused peer
    /// worker accept roots after a pending permit is released.
    peer_notify: Arc<OnceLock<Arc<PeerTlsNotifier>>>,
}

impl fmt::Debug for TlsAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsAdmission")
            .field("pending_limit", &self.pending_limit)
            .field("available_pending", &self.available_pending())
            .field("handshake_limit", &self.handshake_limit)
            .field("available_handshakes", &self.available_handshakes())
            .field("tracked_clients", &self.clients.tracked_clients())
            .finish()
    }
}

impl Default for TlsAdmission {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsAdmission {
    /// Creates a per-worker TLS admission controller with the production caps
    /// ([`TLS_PENDING_MAX`] pending, [`TLS_HANDSHAKE_MAX`] active handshakes).
    pub fn new() -> Self {
        Self::with_limits(TLS_PENDING_MAX, TLS_HANDSHAKE_MAX)
    }

    /// Creates a TLS admission controller with explicit Stage 1 (`pending`)
    /// and Stage 2 (`handshakes`) caps for deterministic testing.
    pub fn with_limits(pending: usize, handshakes: usize) -> Self {
        Self {
            pending: Arc::new(Semaphore::new(pending)),
            handshakes: Arc::new(Semaphore::new(handshakes)),
            pending_limit: pending,
            handshake_limit: handshakes,
            clients: Arc::new(ClientQuotaState::new()),
            last_pressure_ms: AtomicU64::new(0),
            peer_notify: Arc::new(OnceLock::new()),
        }
    }

    /// Attaches the worker-pool peer capacity notifier once during pool setup.
    #[inline]
    pub(crate) fn attach_peer_notify(&self, notify: Arc<PeerTlsNotifier>) {
        let _ = self.peer_notify.set(notify);
    }

    /// Configured Stage 1 (`pending`) capacity.
    #[inline]
    pub fn pending_limit(&self) -> usize {
        self.pending_limit
    }

    /// Configured Stage 2 (`handshakes`) capacity.
    #[inline]
    pub fn handshake_limit(&self) -> usize {
        self.handshake_limit
    }

    /// Currently free Stage 1 (`pending`) permits.
    #[inline]
    pub fn available_pending(&self) -> usize {
        self.pending.available_permits()
    }

    /// Currently free Stage 2 (`handshakes`) permits.
    #[inline]
    pub fn available_handshakes(&self) -> usize {
        self.handshakes.available_permits()
    }

    /// Currently held Stage 1 (`pending`) permits.
    #[inline]
    pub fn in_flight_pending(&self) -> usize {
        self.pending_limit
            .saturating_sub(self.pending.available_permits())
    }

    /// Currently held Stage 2 (`handshakes`) permits.
    #[inline]
    pub fn in_flight_handshakes(&self) -> usize {
        self.handshake_limit
            .saturating_sub(self.handshakes.available_permits())
    }

    /// Whether local Stage 1 (`pending`) occupancy is at or above half of
    /// `pending_limit`, activating the tightened Stage 1 `ClientHello` deadline.
    #[inline]
    pub fn under_pending_pressure(&self) -> bool {
        let threshold = (self.pending_limit / 2).max(1);
        self.in_flight_pending() >= threshold
    }

    /// Checks [`Self::under_pending_pressure`] and stamps `last_pressure_ms`
    /// whenever local pending pressure is active so earlier wave sockets that
    /// entered just before crossing 50% also evict at the 2s Stage 1 checkpoint.
    #[inline]
    pub fn check_and_record_pressure(&self) -> bool {
        if self.under_pending_pressure() {
            let now_ms = self.clients.epoch.elapsed().as_millis() as u64;
            self.last_pressure_ms
                .store(now_ms.max(1), Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// True if local pending pressure is currently active or occurred within
    /// `window`, ensuring an entire flood wave clears cleanly at the 2s Stage 1
    /// checkpoint without affecting calm workers.
    #[inline]
    pub fn under_pending_pressure_recently(&self, window: Duration) -> bool {
        if self.check_and_record_pressure() {
            return true;
        }
        let last = self.last_pressure_ms.load(Ordering::Relaxed);
        if last == 0 {
            return false;
        }
        let now_ms = self.clients.epoch.elapsed().as_millis() as u64;
        now_ms.saturating_sub(last) <= window.as_millis() as u64
    }

    /// Current Stage 1 pending count held by `client` on this worker.
    #[inline]
    pub fn client_in_flight_pending(&self, client: Client) -> usize {
        self.clients.client_pending(client)
    }

    /// Current Stage 2 active handshake count held by `client` on this worker.
    #[inline]
    pub fn client_in_flight_handshakes(&self, client: Client) -> usize {
        self.clients.client_handshakes(client)
    }

    /// Number of distinct client keys currently holding any TLS permit on this
    /// worker (returns to `0` once all handshakes finish or abort).
    #[inline]
    pub fn tracked_clients(&self) -> usize {
        self.clients.tracked_clients()
    }

    /// Total Stage 1 per-client pending rejections on this worker.
    #[inline]
    pub fn refused_client_pending(&self) -> u64 {
        self.clients.refused[ClientRefusalKind::Pending as usize].load(Ordering::Relaxed)
    }

    /// Total Stage 2 per-client active handshake rejections on this worker.
    #[inline]
    pub fn refused_client_handshakes(&self) -> u64 {
        self.clients.refused[ClientRefusalKind::Handshake as usize].load(Ordering::Relaxed)
    }

    /// Lock-free fast path for Stage 1 permit reservation before `poll_accept`.
    #[inline]
    pub fn try_acquire_pending(&self) -> Option<TlsPendingPermit> {
        Arc::clone(&self.pending)
            .try_acquire_owned()
            .ok()
            .map(|permit| TlsPendingPermit {
                permit: Some(permit),
                peer_notify: Arc::clone(&self.peer_notify),
                client_guard: None,
            })
    }

    /// Effective per-client Stage 1 pending cap for `quota`: allows a calm
    /// burst up to `pending_burst_max` (64) below 50% occupancy and tightens
    /// to `pending_pressure_max` (32) once local pending pressure triggers.
    #[inline]
    pub fn effective_client_pending_max(&self, quota: TlsClientQuota) -> usize {
        if self.under_pending_pressure() {
            quota.pending_pressure_max
        } else {
            quota.pending_burst_max
        }
    }

    /// Binds a previously reserved unbound worker Stage 1 permit to `quota`'s
    /// per-client pending cap. Returns `Err(enforced_cap)` with the exact cap
    /// enforced at the refusal check if `quota.client` is already at its
    /// effective Stage 1 limit on this worker.
    pub fn bind_pending_client(
        &self,
        permit: &mut TlsPendingPermit,
        quota: TlsClientQuota,
    ) -> Result<(), usize> {
        debug_assert!(
            permit.client_guard.is_none(),
            "TlsPendingPermit already bound to a client"
        );
        let max = self.effective_client_pending_max(quota);
        if self.clients.try_claim_pending(quota.client, max) {
            permit.client_guard = Some(ClientPendingGuard {
                state: Arc::clone(&self.clients),
                client: quota.client,
                handshake_max: quota.handshake_max,
            });
            Ok(())
        } else {
            Err(max)
        }
    }

    /// Acquires a Stage 1 pending permit and (when `quota` is `Some`) binds it
    /// to that client's per-client pending quota atomically with RAII rollback
    /// on refusal.
    pub fn try_acquire_pending_for(
        &self,
        quota: Option<TlsClientQuota>,
    ) -> Result<TlsPendingPermit, TlsPendingReject> {
        let mut permit = self
            .try_acquire_pending()
            .ok_or(TlsPendingReject::WorkerFull)?;
        if let Some(q) = quota
            && self.bind_pending_client(&mut permit, q).is_err()
        {
            return Err(TlsPendingReject::ClientQuota);
        }
        Ok(permit)
    }

    /// Records a final Stage 1 per-client quota refusal (counter + rate-limited
    /// anomaly) using the exact `cap` enforced before the tentative permit was
    /// dropped.
    #[inline]
    pub fn record_client_pending_refused(&self, client: Client, cap: usize) {
        self.clients
            .record_refusal(ClientRefusalKind::Pending, client, cap);
    }

    /// Records a Stage 2 per-client active handshake quota timeout.
    #[inline]
    pub fn record_client_handshake_refused(&self, client: Client, cap: usize) {
        self.clients
            .record_refusal(ClientRefusalKind::Handshake, client, cap);
    }

    /// Lock-free fast path to claim one per-client Stage 2 active handshake
    /// slot up to `max`, returning a linear RAII guard that releases on drop.
    pub fn try_acquire_client_handshake(
        &self,
        client: Client,
        max: usize,
    ) -> Option<TlsClientHandshakeGuard> {
        if max == 0 {
            return None;
        }
        let sem = self.clients.handshake_semaphore(client, max);
        match sem.try_acquire_owned() {
            Ok(permit) => {
                self.clients.increment_active_handshake(client);
                Some(TlsClientHandshakeGuard {
                    _permit: Some(permit),
                    state: Arc::clone(&self.clients),
                    client,
                })
            }
            Err(_) => {
                self.clients.cleanup_if_idle(client);
                None
            }
        }
    }

    /// Waits asynchronously for one per-client Stage 2 active handshake slot
    /// up to `max`, pacing legitimate parallel bursts without consuming
    /// worker-wide handshake slots or stalling other clients. Cancel-safe:
    /// dropping the returned future before completion returns any concurrently
    /// assigned permit and cleans up idle map entries.
    pub async fn acquire_client_handshake(
        &self,
        client: Client,
        max: usize,
    ) -> Option<TlsClientHandshakeGuard> {
        if max == 0 {
            return None;
        }
        // Declare cleanup guard BEFORE `sem` so on cancel/drop `sem` (and the
        // `acquire_owned` future) drops first and `cleanup_if_idle` sees the
        // updated strong count.
        let _cleanup = CleanupClientOnDrop {
            state: Arc::clone(&self.clients),
            client,
        };
        let sem = self.clients.handshake_semaphore(client, max);
        let permit = sem.acquire_owned().await.ok()?;
        self.clients.increment_active_handshake(client);
        Some(TlsClientHandshakeGuard {
            _permit: Some(permit),
            state: Arc::clone(&self.clients),
            client,
        })
    }

    /// Returns a `Send + 'static` future that resolves with one Stage 1 permit
    /// as soon as capacity returns.
    pub fn acquire_pending_owned(
        &self,
    ) -> impl Future<Output = Option<TlsPendingPermit>> + Send + 'static {
        let sem = Arc::clone(&self.pending);
        let peer_notify = Arc::clone(&self.peer_notify);
        async move {
            sem.acquire_owned()
                .await
                .ok()
                .map(|permit| TlsPendingPermit {
                    permit: Some(permit),
                    peer_notify,
                    client_guard: None,
                })
        }
    }

    /// Lock-free fast path for Stage 2 active handshake permit acquisition.
    #[inline]
    pub fn try_acquire_handshake(&self) -> Option<TlsHandshakePermit> {
        Arc::clone(&self.handshakes)
            .try_acquire_owned()
            .ok()
            .map(|_permit| TlsHandshakePermit { _permit })
    }

    /// Waits asynchronously for one Stage 2 active handshake permit.
    /// Cancel-safe: dropping the returned future before completion returns any
    /// concurrently assigned permit back to the semaphore.
    pub async fn acquire_handshake(&self) -> Option<TlsHandshakePermit> {
        Arc::clone(&self.handshakes)
            .acquire_owned()
            .await
            .ok()
            .map(|_permit| TlsHandshakePermit { _permit })
    }
}

type PendingWaitFut = Pin<Box<dyn Future<Output = Option<TlsPendingPermit>> + Send>>;

/// No-lost-wakeup Stage 1 reservation gate embedded in each worker root accept
/// poller (and fallback TLS `accept_on` loop).
///
/// - When unsaturated (`waiter.is_none()`), reserves permits via the
///   zero-allocation `try_acquire_pending()` fast path.
/// - Only when exhausted constructs and polls ONE persistent `acquire_owned()`
///   waiter with `cx`, registering the caller's waker on the semaphore so
///   permit release directly wakes the accept loop without needing a new
///   kernel epoll edge.
/// - [`Self::clear`] drops any parked waiter (returning any assigned permit)
///   when no active unpaused TLS listener remains.
pub(crate) struct TlsPendingGate {
    admission: Arc<TlsAdmission>,
    waiter: Option<PendingWaitFut>,
}

impl TlsPendingGate {
    pub(crate) fn new(admission: Arc<TlsAdmission>) -> Self {
        Self {
            admission,
            waiter: None,
        }
    }

    #[inline]
    pub(crate) fn admission(&self) -> &Arc<TlsAdmission> {
        &self.admission
    }

    /// Drops any parked semaphore waiter so no pending permit assignment is
    /// retained when all TLS listeners stop, are removed, or enter backoff.
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.waiter = None;
    }

    /// Attempts to reserve one Stage 1 (`pending`) permit without blocking.
    /// Returns `Poll::Pending` only after registering `cx.waker()` on the
    /// underlying semaphore wait queue.
    pub(crate) fn poll_reserve(&mut self, cx: &mut Context<'_>) -> Poll<Option<TlsPendingPermit>> {
        if let Some(waiter) = self.waiter.as_mut() {
            return match waiter.as_mut().poll(cx) {
                Poll::Ready(permit) => {
                    self.waiter = None;
                    Poll::Ready(permit)
                }
                Poll::Pending => Poll::Pending,
            };
        }
        if let Some(permit) = self.admission.try_acquire_pending() {
            return Poll::Ready(Some(permit));
        }
        let mut waiter = Box::pin(self.admission.acquire_pending_owned());
        match waiter.as_mut().poll(cx) {
            Poll::Ready(permit) => Poll::Ready(permit),
            Poll::Pending => {
                self.waiter = Some(waiter);
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener as StdListener,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::{Duration, Instant},
    };

    use caph_codec::base64::pem;
    use caph_http::io::{read_buf, write_all};
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName},
    };
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        listeners::Listeners, runtime::Shared, server::admit_and_handshake, workers::Workers,
    };

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct TempTlsFixture {
        dir: PathBuf,
        cert_path: PathBuf,
        key_path: PathBuf,
        client_cfg: Arc<ClientConfig>,
    }

    impl TempTlsFixture {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("caph-tls-adm-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let issued =
                caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[])
                    .unwrap();
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            std::fs::write(&cert_path, pem("CERTIFICATE", &issued.cert_der)).unwrap();
            std::fs::write(&key_path, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(issued.cert_der)).unwrap();
            let client_cfg = caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();
            Self {
                dir,
                cert_path,
                key_path,
                client_cfg,
            }
        }
    }

    impl Drop for TempTlsFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn free_port() -> u16 {
        use std::{collections::HashSet, sync::OnceLock};
        static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
        let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
        loop {
            let port = StdListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            if used.lock().unwrap().insert(port) {
                return port;
            }
        }
    }

    fn make_tls_shared(fx: &TempTlsFixture, tls_port: u16, read_header: &str) -> Arc<Shared> {
        let http_redirect_port = free_port();
        let cfg = caph_config::load_str(
            "Caphfile",
            &format!(
                "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader {read_header}\n  }}\n}}\n\
                 https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                fx.cert_path.display(),
                fx.key_path.display()
            ),
            &|_| None,
        )
        .unwrap();
        Shared::new(cfg).unwrap()
    }

    async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cond()
    }

    fn sample_client_hello(client_cfg: &Arc<ClientConfig>) -> Vec<u8> {
        let mut conn = rustls::ClientConnection::new(
            Arc::clone(client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut out).unwrap();
        }
        assert!(out.len() > 5 && out[0] == 0x16);
        out
    }

    async fn https_get_ok(port: u16, client_cfg: Arc<ClientConfig>) -> String {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tls =
            caph_tls::connect(tcp, client_cfg, ServerName::try_from("localhost").unwrap())
                .await
                .unwrap();
        write_all(
            &mut tls,
            b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        while let Ok(n) = read_buf(&mut tls, &mut out).await {
            if n == 0 {
                break;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn http_get_ok(port: u16) -> String {
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        write_all(
            &mut tcp,
            b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        while read_buf(&mut tcp, &mut out).await.unwrap() > 0 {}
        String::from_utf8_lossy(&out).into_owned()
    }

    struct CountingWaker(AtomicUsize);
    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn default_limits_and_per_worker_isolation() {
        assert_eq!(TLS_PENDING_MAX, 256);
        assert_eq!(TLS_HANDSHAKE_MAX, 128);
        assert_eq!(TLS_ACCEPT_QUANTUM, 16);

        let def = TlsAdmission::new();
        assert_eq!(def.pending_limit(), TLS_PENDING_MAX);
        assert_eq!(def.handshake_limit(), TLS_HANDSHAKE_MAX);
        assert_eq!(def.available_pending(), TLS_PENDING_MAX);
        assert_eq!(def.available_handshakes(), TLS_HANDSHAKE_MAX);
        assert_eq!(def.in_flight_pending(), 0);
        assert_eq!(def.in_flight_handshakes(), 0);

        let workers = Workers::start(2).unwrap();
        let a0 = workers.tls_admission(0);
        let a1 = workers.tls_admission(1);
        assert!(
            !Arc::ptr_eq(&a0, &a1),
            "each worker thread must own an independent Arc<TlsAdmission>"
        );
        assert_eq!(a0.available_pending(), TLS_PENDING_MAX);
        assert_eq!(a0.available_handshakes(), TLS_HANDSHAKE_MAX);
        assert_eq!(a1.available_pending(), TLS_PENDING_MAX);
        assert_eq!(a1.available_handshakes(), TLS_HANDSHAKE_MAX);
    }

    #[test]
    fn permit_conservation_across_all_handshake_outcomes() {
        block_on(async {
            let fx = TempTlsFixture::new("conservation");
            let shared = make_tls_shared(&fx, 8443, "150ms");
            let adm = Arc::new(TlsAdmission::with_limits(4, 2));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // 1. Success: both permits are released BEFORE the established
            //    ServerTls stream is dropped.
            {
                let client_cfg = Arc::clone(&fx.client_cfg);
                let client_task = tokio::spawn(async move {
                    let tcp = TcpStream::connect(addr).await.unwrap();
                    caph_tls::connect(tcp, client_cfg, ServerName::try_from("localhost").unwrap())
                        .await
                        .unwrap()
                });
                let (server_tcp, peer) = listener.accept().await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let established = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    Instant::now(),
                )
                .await
                .expect("valid TLS handshake must succeed");
                let _client_tls = client_task.await.unwrap();
                // Still holding `established` open: permits must ALREADY be 4 and 2.
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
                drop(established);
            }

            // 2. EOF before ClientHello: Stage 1 detects Ok(0), never consumes
            //    `handshakes`, and releases `pending`.
            {
                let client = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                drop(client);
                let pending = adm.try_acquire_pending().unwrap();
                let res = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    Instant::now(),
                )
                .await;
                assert!(res.is_none());
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }

            // 3. Silent timeout: Stage 1 times out under `readHeader` (150ms),
            //    never touches `handshakes`, and releases `pending`.
            {
                let _silent = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let res = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    Instant::now(),
                )
                .await;
                assert!(res.is_none());
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }

            // 4. Invalid ClientHello: passes Stage 1 & 2, fails rustls parse,
            //    and releases both permits cleanly.
            {
                let mut bad = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                write_all(&mut bad, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let res = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    Instant::now(),
                )
                .await;
                assert!(res.is_none());
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }

            // 5a. Dropped future mid-Stage-1 (silent peek).
            {
                let _silent = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let task = tokio::spawn({
                    let shared = Arc::clone(&shared);
                    let adm = Arc::clone(&adm);
                    async move {
                        admit_and_handshake(
                            &shared,
                            server_tcp,
                            peer,
                            8443,
                            adm,
                            pending,
                            Instant::now(),
                        )
                        .await
                    }
                });
                tokio::time::sleep(Duration::from_millis(15)).await;
                assert_eq!(adm.available_pending(), 3);
                assert_eq!(adm.available_handshakes(), 2);
                task.abort();
                let _ = task.await;
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }

            // 5b. Dropped future mid-Stage-2 (waiting on `handshakes` semaphore,
            //     including when a permit is released right before cancellation).
            {
                let held_h1 = adm.try_acquire_handshake().unwrap();
                let held_h2 = adm.try_acquire_handshake().unwrap();
                assert_eq!(adm.available_handshakes(), 0);

                let mut client = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                // Send a complete ClientHello so Stage 1 finishes and task parks on Stage 2.
                let ch = sample_client_hello(&fx.client_cfg);
                write_all(&mut client, &ch).await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let task = tokio::spawn({
                    let shared = Arc::clone(&shared);
                    let adm = Arc::clone(&adm);
                    async move {
                        admit_and_handshake(
                            &shared,
                            server_tcp,
                            peer,
                            8443,
                            adm,
                            pending,
                            Instant::now(),
                        )
                        .await
                    }
                });
                tokio::time::sleep(Duration::from_millis(15)).await;
                assert_eq!(adm.available_pending(), 3);
                assert_eq!(adm.available_handshakes(), 0);
                // Release one active permit right before aborting the parked task
                // to exercise Tokio Semaphore cancel-safety.
                drop(held_h1);
                task.abort();
                let _ = task.await;
                drop(held_h2);
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }

            // 5c. Dropped future mid-Stage-3 (inside boxed `caph_tls::accept`).
            {
                let mut partial = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                // Complete ClientHello enters Stage 3 and waits for client's Finished.
                let ch = sample_client_hello(&fx.client_cfg);
                write_all(&mut partial, &ch).await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let task = tokio::spawn({
                    let shared = Arc::clone(&shared);
                    let adm = Arc::clone(&adm);
                    async move {
                        admit_and_handshake(
                            &shared,
                            server_tcp,
                            peer,
                            8443,
                            adm,
                            pending,
                            Instant::now(),
                        )
                        .await
                    }
                });
                assert!(
                    wait_until(Duration::from_millis(200), || {
                        adm.available_handshakes() == 1
                    })
                    .await,
                    "task must enter Stage 3 and hold 1 handshake permit"
                );
                assert_eq!(adm.available_pending(), 3);
                task.abort();
                let _ = task.await;
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 2);
            }
        });
    }

    #[test]
    fn silent_tcp_connections_hold_pending_only_and_never_block_real_tls_handshakes() {
        block_on(async {
            let fx = TempTlsFixture::new("silent-isolation");
            let tls_port = free_port();
            let shared = make_tls_shared(&fx, tls_port, "5s");
            let workers = Arc::new(Workers::start_with_tls_limits(1, 6, 2).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Open 4 silent TCP sockets (> handshake_limit=2, < pending_limit=6).
            let mut silent = Vec::new();
            for _ in 0..4 {
                silent.push(TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap());
            }
            assert!(
                wait_until(Duration::from_secs(1), || adm.in_flight_pending() == 4).await,
                "expected 4 pending sockets, got {}",
                adm.in_flight_pending()
            );
            assert_eq!(
                adm.available_handshakes(),
                2,
                "silent TCP sockets must NEVER consume active handshake permits"
            );

            // Real TLS clients complete quickly while all 4 silent sockets stay open.
            let t0 = Instant::now();
            let mut established = Vec::new();
            for _ in 0..4 {
                let tcp = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
                let mut tls = caph_tls::connect(
                    tcp,
                    Arc::clone(&fx.client_cfg),
                    ServerName::try_from("localhost").unwrap(),
                )
                .await
                .unwrap();
                write_all(&mut tls, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let mut reply = Vec::new();
                while !reply.ends_with(b"\r\n\r\nok") {
                    assert!(read_buf(&mut tls, &mut reply).await.unwrap() > 0);
                }
                established.push(tls);
            }
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "real TLS handshakes took {:?} despite free handshake permits",
                t0.elapsed()
            );
            // Established keep-alive TLS connections hold ZERO admission permits.
            assert_eq!(adm.in_flight_pending(), 4);
            assert_eq!(adm.available_handshakes(), 2);

            drop(silent);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 6 && adm.available_handshakes() == 2
                })
                .await,
                "permits must return to (6, 2) after silent sockets close, got ({}, {})",
                adm.available_pending(),
                adm.available_handshakes()
            );

            drop(established);
            listeners.stop_all();
        });
    }

    #[test]
    fn plain_http_stays_unstarved_when_tls_pending_and_active_are_saturated() {
        block_on(async {
            let fx = TempTlsFixture::new("plain-unstarved");
            let plain_port = free_port();
            let tls_port = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                     http://localhost:{plain_port} {{\n  respond /ok \"ok\"\n}}\n\
                     https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display()
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start_with_tls_limits(1, 3, 1).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Saturate active handshakes (1/1) with a complete ClientHello that
            // pauses before Finished, plus saturate remaining pending slots
            // (3/3) and queue 8 more connections in the TLS listen backlog.
            let mut active_staller = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let ch = sample_client_hello(&fx.client_cfg);
            write_all(&mut active_staller, &ch).await.unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || adm.available_handshakes() == 0).await,
                "active handshake slot must saturate to 0"
            );

            let mut tls_flood = Vec::new();
            for _ in 0..10 {
                tls_flood.push(TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap());
            }
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 0 && adm.available_handshakes() == 0
                })
                .await,
                "both TLS pending and active slots must be 100% saturated"
            );

            // Plain HTTP listener on the exact same worker must stay 100% unstarved.
            let t0 = Instant::now();
            for _ in 0..32 {
                let reply = tokio::time::timeout(Duration::from_secs(1), http_get_ok(plain_port))
                    .await
                    .expect("plain HTTP request must never starve under TLS saturation");
                assert!(
                    reply.starts_with("HTTP/1.1 200") && reply.ends_with("ok"),
                    "unexpected plain HTTP reply: {reply}"
                );
            }
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "32 plain HTTP requests took {:?} under saturated TLS",
                t0.elapsed()
            );

            // TLS remained strictly capped throughout.
            assert_eq!(adm.available_pending(), 0);
            assert_eq!(adm.available_handshakes(), 0);

            drop(active_staller);
            drop(tls_flood);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    adm.available_pending() == 3 && adm.available_handshakes() == 1
                })
                .await,
                "permits must return cleanly after flood closes: ({}, {})",
                adm.available_pending(),
                adm.available_handshakes()
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn wake_on_release_zero_lost_wakeups_and_zero_busy_spin() {
        block_on(async {
            // Part A: deterministic unit verification of TlsPendingGate.
            let adm = Arc::new(TlsAdmission::with_limits(2, 1));
            let mut gate = TlsPendingGate::new(Arc::clone(&adm));
            let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            let mut cx = Context::from_waker(&waker);

            let p1 = match gate.poll_reserve(&mut cx) {
                Poll::Ready(Some(p)) => p,
                other => panic!("expected fast-path permit 1, got {other:?}"),
            };
            let p2 = match gate.poll_reserve(&mut cx) {
                Poll::Ready(Some(p)) => p,
                other => panic!("expected fast-path permit 2, got {other:?}"),
            };
            assert_eq!(adm.available_pending(), 0);
            assert!(gate.waiter.is_none());

            // Exhausted: registers persistent waiter and does NOT wake itself.
            assert!(matches!(gate.poll_reserve(&mut cx), Poll::Pending));
            assert!(gate.waiter.is_some());
            assert_eq!(counter.0.load(Ordering::SeqCst), 0);

            // Re-polling while still saturated must NOT busy-spin / self-wake.
            assert!(matches!(gate.poll_reserve(&mut cx), Poll::Pending));
            assert_eq!(counter.0.load(Ordering::SeqCst), 0);

            // Releasing 1 permit (full -> N - 1) immediately wakes the gate.
            drop(p1);
            assert_eq!(
                counter.0.load(Ordering::SeqCst),
                1,
                "dropping 1 permit from full must wake TlsPendingGate immediately"
            );

            // Next poll consumes the granted permit directly and clears waiter.
            let p3 = match gate.poll_reserve(&mut cx) {
                Poll::Ready(Some(p)) => p,
                other => panic!("expected granted permit on wakeup, got {other:?}"),
            };
            assert!(gate.waiter.is_none());

            // Clearing a waiter that was already granted a permit returns it
            // back to the semaphore with zero leak.
            assert!(matches!(gate.poll_reserve(&mut cx), Poll::Pending));
            drop(p2);
            assert_eq!(counter.0.load(Ordering::SeqCst), 2);
            gate.clear();
            drop(p3);
            assert_eq!(adm.available_pending(), 2);

            // Part B: end-to-end worker root accept wakeup without any new
            // kernel epoll edge when pending drops from N to N - 1.
            let fx = TempTlsFixture::new("wake-e2e");
            let tls_port = free_port();
            let shared = make_tls_shared(&fx, tls_port, "5s");
            let workers = Arc::new(Workers::start_with_tls_limits(1, 2, 1).unwrap());
            let worker_adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Fill pending to N = 2 with 2 silent sockets.
            let s1 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let s2 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || worker_adm.available_pending()
                    == 0)
                .await
            );

            // Queue client #3 in the kernel accept backlog while pending is
            // 100% saturated, and start its TLS handshake right now. No new
            // connections arrive after this point (no new epoll edge).
            let client3_tcp = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let client3_cfg = Arc::clone(&fx.client_cfg);
            let client3 = tokio::spawn(async move {
                let mut tls = caph_tls::connect(
                    client3_tcp,
                    client3_cfg,
                    ServerName::try_from("localhost").unwrap(),
                )
                .await
                .unwrap();
                write_all(
                    &mut tls,
                    b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut out = Vec::new();
                while let Ok(n) = read_buf(&mut tls, &mut out).await {
                    if n == 0 {
                        break;
                    }
                }
                String::from_utf8_lossy(&out).into_owned()
            });

            // Wait briefly so client #3 is queued in backlog while worker root
            // is parked on the semaphore waiter (not spinning).
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(
                !client3.is_finished(),
                "client #3 must wait while pending is full"
            );

            // Drop ONE silent socket (pending drops from 2 -> 1): semaphore
            // wakeup must trigger root poll_accept immediately without waiting
            // for TICK or a new connection.
            let t_release = Instant::now();
            drop(s1);
            let reply = tokio::time::timeout(Duration::from_secs(1), client3)
                .await
                .expect("queued TLS client must wake immediately on permit release")
                .unwrap();
            assert!(
                t_release.elapsed() < Duration::from_millis(500),
                "wake-on-release took too long: {:?}",
                t_release.elapsed()
            );
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.ends_with("ok"),
                "unexpected TLS reply: {reply}"
            );

            drop(s2);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    worker_adm.available_pending() == 2 && worker_adm.available_handshakes() == 1
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn single_absolute_deadline_bounds_combined_peek_active_wait_and_handshake() {
        block_on(async {
            let fx = TempTlsFixture::new("single-deadline");
            let shared = make_tls_shared(&fx, 8443, "250ms");
            let adm = Arc::new(TlsAdmission::with_limits(4, 1));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Case A: spend ~90ms in Stage 1 peek + ~80ms in Stage 2 active
            // wait + remaining ~80ms in Stage 3 handshake. Total timeout must
            // fire near 250ms from accepted_at (never reset per stage).
            {
                let held_active = adm.try_acquire_handshake().unwrap();
                let mut client = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let accepted_at = Instant::now();

                let ch = sample_client_hello(&fx.client_cfg);
                let driver = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    // Send complete ClientHello to exit Stage 1 and enter
                    // Stage 2, then pause in Stage 3 waiting for Finished.
                    write_all(&mut client, &ch).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    drop(held_active);
                    // Keep client open until server aborts at deadline (drain
                    // ServerHello without closing the socket early).
                    let mut drain = Vec::new();
                    let _ = tokio::time::timeout(Duration::from_millis(500), async {
                        while read_buf(&mut client, &mut drain).await.is_ok_and(|n| n > 0) {}
                    })
                    .await;
                });

                let res = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    accepted_at,
                )
                .await;
                let elapsed = accepted_at.elapsed();
                assert!(res.is_none(), "incomplete handshake must time out");
                assert!(
                    elapsed >= Duration::from_millis(220) && elapsed < Duration::from_millis(380),
                    "single deadline must bound combined peek + wait + handshake near 250ms, got {elapsed:?}"
                );
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 1);
                driver.await.unwrap();
            }

            // Case B: scheduling delay already exceeded readHeader before task
            // starts -> aborts immediately without consuming handshakes.
            {
                let mut client = TcpStream::connect(addr).await.unwrap();
                let (server_tcp, peer) = listener.accept().await.unwrap();
                write_all(&mut client, &[0x16, 0x03, 0x01, 0x00, 0x40])
                    .await
                    .unwrap();
                let pending = adm.try_acquire_pending().unwrap();
                let backdated = Instant::now() - Duration::from_millis(300);
                let t0 = Instant::now();
                let res = admit_and_handshake(
                    &shared,
                    server_tcp,
                    peer,
                    8443,
                    Arc::clone(&adm),
                    pending,
                    backdated,
                )
                .await;
                assert!(res.is_none());
                assert!(
                    t0.elapsed() < Duration::from_millis(100),
                    "expired deadline must abort immediately, took {:?}",
                    t0.elapsed()
                );
                assert_eq!(adm.available_pending(), 4);
                assert_eq!(adm.available_handshakes(), 1);
            }
        });
    }

    #[test]
    fn stopping_all_tls_listeners_clears_saturated_waiter_without_permit_leak() {
        block_on(async {
            let fx = TempTlsFixture::new("stop-clear");
            let tls_port = free_port();
            let shared = make_tls_shared(&fx, tls_port, "5s");
            let workers = Arc::new(Workers::start_with_tls_limits(1, 2, 1).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let s1 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let s2 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let _s3_backlog = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            assert!(wait_until(Duration::from_secs(1), || adm.available_pending() == 0).await);
            // Allow worker root to register the persistent waiter on the 3rd connection.
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Remove all TLS listeners while saturated, then drop existing sockets.
            listeners.stop_all();
            drop(s1);
            drop(s2);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 2 && adm.available_handshakes() == 1
                })
                .await,
                "stopping all TLS listeners must drop waiter and release all permits, got ({}, {})",
                adm.available_pending(),
                adm.available_handshakes()
            );
        });
    }

    #[test]
    fn fallback_accept_on_shares_tls_admission_and_keeps_plain_unstarved() {
        block_on(async {
            let fx = TempTlsFixture::new("fallback-shared");
            let plain_port = free_port();
            let tls_port_a = free_port();
            let tls_port_b = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                     http://localhost:{plain_port} {{\n  respond /ok \"ok\"\n}}\n\
                     https://localhost:{tls_port_a} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n\
                     https://localhost:{tls_port_b} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display(),
                    fx.cert_path.display(),
                    fx.key_path.display(),
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let adm = Arc::new(TlsAdmission::with_limits(2, 1));
            let mut listeners = Listeners::with_fallback_tls_admission(Arc::clone(&adm));
            listeners.reconcile(&shared).await.unwrap();

            // One silent socket on each TLS port exhausts the shared 2-permit cap.
            let s_a = TcpStream::connect(("127.0.0.1", tls_port_a)).await.unwrap();
            let s_b = TcpStream::connect(("127.0.0.1", tls_port_b)).await.unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || adm.available_pending() == 0).await,
                "both fallback accept_on TLS ports must share one TlsAdmission"
            );
            assert_eq!(adm.available_handshakes(), 1);

            // Plain HTTP port remains completely unstarved.
            let plain_reply = tokio::time::timeout(Duration::from_secs(1), http_get_ok(plain_port))
                .await
                .expect("plain fallback listener must stay unstarved");
            assert!(plain_reply.ends_with("ok"));

            // Queue a real TLS client on port B, then close silent socket on port A:
            // releasing the shared permit must wake port B immediately.
            let client_cfg = Arc::clone(&fx.client_cfg);
            let tls_req = tokio::spawn(async move { https_get_ok(tls_port_b, client_cfg).await });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!tls_req.is_finished());

            drop(s_a);
            let tls_reply = tokio::time::timeout(Duration::from_secs(1), tls_req)
                .await
                .expect("fallback accept_on must wake on shared permit release")
                .unwrap();
            assert!(tls_reply.starts_with("HTTP/1.1 200") && tls_reply.ends_with("ok"));

            drop(s_b);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 2 && adm.available_handshakes() == 1
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn pre_handshake_future_boxes_rustls_accept_and_stays_compact() {
        block_on(async {
            let fx = TempTlsFixture::new("frame-size");
            let shared = make_tls_shared(&fx, 8443, "5s");
            let adm = Arc::new(TlsAdmission::with_limits(4, 2));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _c1 = TcpStream::connect(addr).await.unwrap();
            let (s1, peer1) = listener.accept().await.unwrap();
            let _c2 = TcpStream::connect(addr).await.unwrap();
            let (s2, _) = listener.accept().await.unwrap();

            let pending = adm.try_acquire_pending().unwrap();
            let stage_fut = admit_and_handshake(
                &shared,
                s1,
                peer1,
                8443,
                Arc::clone(&adm),
                pending,
                Instant::now(),
            );
            let raw_accept_fut = caph_tls::accept(s2, shared.tls_for_port(8443));

            let stage_size = std::mem::size_of_val(&stage_fut);
            let raw_size = std::mem::size_of_val(&raw_accept_fut);
            assert!(
                stage_size * 2 < raw_size,
                "pre-handshake future must box caph_tls::accept instead of embedding it (got {stage_size} B vs raw caph_tls::accept {raw_size} B)"
            );
            drop(stage_fut);
            drop(raw_accept_fut);
            assert_eq!(adm.available_pending(), 4);
            assert_eq!(adm.available_handshakes(), 2);
        });
    }

    #[test]
    fn worker_root_shares_tls_admission_across_multiple_tls_listeners_without_lost_wakeup() {
        block_on(async {
            let fx = TempTlsFixture::new("multi-tls-worker");
            let tls_port_a = free_port();
            let tls_port_b = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip off\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                     https://localhost:{tls_port_a} {{\n  tls {} {}\n  respond /ok \"ok-a\"\n}}\n\
                     https://localhost:{tls_port_b} {{\n  tls {} {}\n  respond /ok \"ok-b\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display(),
                    fx.cert_path.display(),
                    fx.key_path.display(),
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start_with_tls_limits(1, 2, 1).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Fill both pending permits on port A so port A has no further
            // backlog while port B has a queued real TLS client.
            let s1 = TcpStream::connect(("127.0.0.1", tls_port_a)).await.unwrap();
            let s2 = TcpStream::connect(("127.0.0.1", tls_port_a)).await.unwrap();
            assert!(wait_until(Duration::from_secs(1), || adm.available_pending() == 0).await);

            let client_cfg = Arc::clone(&fx.client_cfg);
            let client_b = tokio::spawn(async move { https_get_ok(tls_port_b, client_cfg).await });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!client_b.is_finished());

            // Dropping one silent socket on port A releases a permit; even if
            // round-robin visits empty port A first (`Poll::Pending`), port A
            // must drop its unused permit immediately so port B accepts in the
            // very same tick with zero lost wakeup.
            drop(s1);
            let reply = tokio::time::timeout(Duration::from_secs(1), client_b)
                .await
                .expect("port B must wake immediately when port A releases a permit")
                .unwrap();
            assert!(
                reply.starts_with("HTTP/1.1 200") && reply.ends_with("ok-b"),
                "unexpected port B reply: {reply}"
            );

            drop(s2);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 2 && adm.available_handshakes() == 1
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn general_admission_refusal_releases_tls_pending_permit_immediately() {
        block_on(async {
            let fx = TempTlsFixture::new("adm-refusal");
            let tls_port = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip 2\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                     https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display()
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start_with_tls_limits(1, 8, 4).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Hold 2 admitted silent sockets (filling max_connections_per_ip = 2).
            let s1 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            let s2 = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            assert!(
                wait_until(Duration::from_secs(1), || {
                    shared.admission.open() == 2 && adm.in_flight_pending() == 2
                })
                .await
            );

            // Attempt 6 more TLS connections that general admission must refuse;
            // each refused connection must drop its reserved `TlsPendingPermit`
            // immediately with zero permit leak.
            let mut refused = Vec::new();
            for _ in 0..6 {
                refused.push(TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap());
            }
            assert!(
                wait_until(Duration::from_secs(1), || {
                    shared.admission.stats().refused_per_client >= 6
                        && adm.in_flight_pending() == 2
                        && adm.available_pending() == 6
                })
                .await,
                "expected 6 per-IP refusals with zero permit leak, got refused={}, in_flight={}, available={}",
                shared.admission.stats().refused_per_client,
                adm.in_flight_pending(),
                adm.available_pending()
            );
            assert_eq!(adm.available_handshakes(), 4);

            drop(refused);
            drop(s1);
            drop(s2);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == 8 && adm.available_handshakes() == 4
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn exact_quantum_boundary_transitions_cleanly_to_waiter_and_wakes_on_release() {
        block_on(async {
            let fx = TempTlsFixture::new("quantum-boundary");
            let tls_port = free_port();
            let shared = make_tls_shared(&fx, tls_port, "5s");
            // Pending limit equals TLS_ACCEPT_QUANTUM (16) so a burst hits both
            // quantum and saturation on the exact same boundary.
            let workers =
                Arc::new(Workers::start_with_tls_limits(1, TLS_ACCEPT_QUANTUM, 4).unwrap());
            let adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            let mut silent = Vec::with_capacity(TLS_ACCEPT_QUANTUM);
            for _ in 0..TLS_ACCEPT_QUANTUM {
                silent.push(TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap());
            }
            assert!(
                wait_until(Duration::from_secs(1), || adm.available_pending() == 0).await,
                "exact TLS_ACCEPT_QUANTUM silent sockets must fill pending"
            );
            assert_eq!(adm.available_handshakes(), 4);

            // Queue one real TLS client while saturated at the quantum boundary.
            let client_cfg = Arc::clone(&fx.client_cfg);
            let queued = tokio::spawn(async move { https_get_ok(tls_port, client_cfg).await });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!queued.is_finished());

            // Release 1 silent socket -> semaphore wakes root accept loop immediately.
            silent.pop();
            let reply = tokio::time::timeout(Duration::from_secs(1), queued)
                .await
                .expect("queued client at exact quantum boundary must wake on release")
                .unwrap();
            assert!(reply.starts_with("HTTP/1.1 200") && reply.ends_with("ok"));

            drop(silent);
            assert!(
                wait_until(Duration::from_secs(1), || {
                    adm.available_pending() == TLS_ACCEPT_QUANTUM && adm.available_handshakes() == 4
                })
                .await
            );
            listeners.stop_all();
        });
    }

    #[test]
    fn per_client_tls_quotas_isolate_abusive_ip_and_bypass_when_off() {
        block_on(async {
            // 1. Quota derivation and IPv4 / IPv4-mapped / IPv6 /64 bucketing.
            let v4_a: IpAddr = "198.51.100.1".parse().unwrap();
            let v4_a_mapped: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
            let v4_b: IpAddr = "198.51.100.2".parse().unwrap();
            let v6_a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
            let v6_a2: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
            let v6_b: IpAddr = "2001:db8:1:3::1".parse().unwrap();

            assert_eq!(
                TlsClientQuota::from_per_client_limit(v4_a, None, false),
                None
            );
            assert_eq!(
                TlsClientQuota::from_per_client_limit(v4_a, Some(512), true),
                None
            );
            let q_default = TlsClientQuota::from_per_client_limit(v4_a, Some(512), false).unwrap();
            assert_eq!(q_default.pending_burst_max, TLS_CLIENT_PENDING_BURST_MAX);
            assert_eq!(q_default.pending_pressure_max, TLS_CLIENT_PENDING_MAX);
            assert_eq!(q_default.handshake_max, TLS_CLIENT_HANDSHAKE_MAX);
            let q_small = TlsClientQuota::from_per_client_limit(v4_a, Some(10), false).unwrap();
            assert_eq!(q_small.pending_burst_max, 10);
            assert_eq!(q_small.pending_pressure_max, 10);
            assert_eq!(q_small.handshake_max, 10);

            // 2. Per-client pending (64 calm burst / 32 under pressure) and
            //    handshake (16) quotas isolate an abusive client without
            //    affecting other IPs, and RAII guards release cleanly on drop
            //    and unwind.
            let adm = Arc::new(TlsAdmission::new());
            let q_a = TlsClientQuota::from_per_client_limit(v4_a, Some(512), false).unwrap();
            let q_a_mapped =
                TlsClientQuota::from_per_client_limit(v4_a_mapped, Some(512), false).unwrap();
            let q_b = TlsClientQuota::from_per_client_limit(v4_b, Some(512), false).unwrap();
            assert_eq!(q_a.client, q_a_mapped.client);

            let mut a_pending = Vec::with_capacity(TLS_CLIENT_PENDING_BURST_MAX);
            for _ in 0..TLS_CLIENT_PENDING_BURST_MAX {
                a_pending.push(adm.try_acquire_pending_for(Some(q_a)).unwrap());
            }
            assert_eq!(
                adm.try_acquire_pending_for(Some(q_a_mapped)).err(),
                Some(TlsPendingReject::ClientQuota),
                "IPv4-mapped peer must share the IPv4 pending quota"
            );
            assert_eq!(
                adm.available_pending(),
                TLS_PENDING_MAX - TLS_CLIENT_PENDING_BURST_MAX
            );
            assert_eq!(
                adm.client_in_flight_pending(q_a.client),
                TLS_CLIENT_PENDING_BURST_MAX
            );

            // Under local pending pressure (`in_flight_pending >= 128`), a new
            // abusive client is tightened to `TLS_CLIENT_PENDING_MAX` (32).
            let pressure_holders: Vec<_> = (0..64)
                .map(|_| adm.try_acquire_pending().unwrap())
                .collect();
            assert!(adm.under_pending_pressure());
            let mut b_pressure_pending = Vec::with_capacity(TLS_CLIENT_PENDING_MAX);
            for _ in 0..TLS_CLIENT_PENDING_MAX {
                b_pressure_pending.push(adm.try_acquire_pending_for(Some(q_b)).unwrap());
            }
            assert_eq!(
                adm.try_acquire_pending_for(Some(q_b)).err(),
                Some(TlsPendingReject::ClientQuota),
                "under pending pressure, per-client cap must tighten to 32"
            );
            drop((b_pressure_pending, pressure_holders));
            assert!(!adm.under_pending_pressure());

            // Innocent IPv4 peer B succeeds with zero stall.
            let b_pending = adm.try_acquire_pending_for(Some(q_b)).unwrap();
            assert_eq!(adm.client_in_flight_pending(q_b.client), 1);

            // IPv6 /64 quota shared across suffix addresses, distinct across /64s.
            let q_v6_a1 = TlsClientQuota::from_per_client_limit(v6_a1, Some(2), false).unwrap();
            let q_v6_a2 = TlsClientQuota::from_per_client_limit(v6_a2, Some(2), false).unwrap();
            let q_v6_b = TlsClientQuota::from_per_client_limit(v6_b, Some(2), false).unwrap();
            let _v6_1 = adm.try_acquire_pending_for(Some(q_v6_a1)).unwrap();
            let _v6_2 = adm.try_acquire_pending_for(Some(q_v6_a2)).unwrap();
            assert_eq!(
                adm.try_acquire_pending_for(Some(q_v6_a1)).err(),
                Some(TlsPendingReject::ClientQuota)
            );
            let _v6_other = adm.try_acquire_pending_for(Some(q_v6_b)).unwrap();

            // Stage 2 per-client active handshake quota (16) isolates client A
            // while client B acquires immediately, and async waiters wake cleanly
            // when a permit drops or cancel cleanly without leaks.
            let mut a_hs = Vec::with_capacity(TLS_CLIENT_HANDSHAKE_MAX);
            for _ in 0..TLS_CLIENT_HANDSHAKE_MAX {
                a_hs.push(
                    adm.try_acquire_client_handshake(q_a.client, q_a.handshake_max)
                        .unwrap(),
                );
            }
            assert!(
                adm.try_acquire_client_handshake(q_a.client, q_a.handshake_max)
                    .is_none()
            );
            let b_hs = adm
                .try_acquire_client_handshake(q_b.client, q_b.handshake_max)
                .unwrap();

            // Cancel a parked async waiter on client A and confirm zero leak.
            let parked_a = tokio::spawn({
                let adm = Arc::clone(&adm);
                async move {
                    adm.acquire_client_handshake(q_a.client, q_a.handshake_max)
                        .await
                }
            });
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(!parked_a.is_finished());
            parked_a.abort();
            let _ = parked_a.await;

            // Panic unwind releases both pending and handshake RAII guards cleanly.
            let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _p = adm.try_acquire_pending_for(Some(q_b)).unwrap();
                let _h = adm
                    .try_acquire_client_handshake(q_b.client, q_b.handshake_max)
                    .unwrap();
                panic!("simulated unwind while holding per-client TLS guards");
            }));
            assert!(unwind_res.is_err());
            assert_eq!(adm.client_in_flight_pending(q_b.client), 1);
            assert_eq!(adm.client_in_flight_handshakes(q_b.client), 1);

            drop((a_pending, b_pending, _v6_1, _v6_2, _v6_other, a_hs, b_hs));
            assert_eq!(adm.available_pending(), TLS_PENDING_MAX);
            assert_eq!(adm.available_handshakes(), TLS_HANDSHAKE_MAX);
            assert_eq!(adm.tracked_clients(), 0);

            // 3. End-to-end live single-worker server with production default
            //    `max_connections_per_ip 512` (256 pending, 128 handshakes):
            //    one abusive IP is capped at 64 calm pending (32 under pressure)
            //    and 16 active handshakes while a second IP (127.0.0.2) completes
            //    HTTPS immediately.
            let fx = TempTlsFixture::new("per-client-live");
            let tls_port = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip 512\n  timeouts {{\n    readHeader 5s\n  }}\n}}\n\
                     https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display()
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start(1).unwrap());
            let worker_adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // 3a. Open 72 silent sockets from 127.0.0.1: strictly capped at 64 calm pending.
            let mut silent_flood = Vec::with_capacity(72);
            for _ in 0..72 {
                silent_flood.push(TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap());
            }
            assert!(
                wait_until(Duration::from_secs(2), || {
                    worker_adm.in_flight_pending() == TLS_CLIENT_PENDING_BURST_MAX
                        && worker_adm.available_pending()
                            == TLS_PENDING_MAX - TLS_CLIENT_PENDING_BURST_MAX
                        && worker_adm.refused_client_pending() >= 8
                })
                .await,
                "expected 64 pending and >=8 client pending refusals, got pending={}, available={}, refused={}",
                worker_adm.in_flight_pending(),
                worker_adm.available_pending(),
                worker_adm.refused_client_pending()
            );

            // Second distinct client IP (127.0.0.2) connects and finishes HTTPS
            // cleanly while 127.0.0.1 sits at its pending cap!
            let sock2 = tokio::net::TcpSocket::new_v4().unwrap();
            sock2.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let tcp2 = sock2
                .connect(std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)))
                .await
                .unwrap();
            let mut tls2 = caph_tls::connect(
                tcp2,
                Arc::clone(&fx.client_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .await
            .unwrap();
            write_all(
                &mut tls2,
                b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut out2 = Vec::new();
            while let Ok(n) = read_buf(&mut tls2, &mut out2).await {
                if n == 0 {
                    break;
                }
            }
            assert!(
                String::from_utf8_lossy(&out2).ends_with("ok"),
                "second client IP must stay unstarved when first IP hits pending cap"
            );
            drop(tls2);

            drop(silent_flood);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    worker_adm.in_flight_pending() == 0 && worker_adm.tracked_clients() == 0
                })
                .await
            );

            // 3b. Open 24 complete-ClientHello stalled sockets from 127.0.0.1:
            //     strictly capped at 16 active handshakes (leaving 112/128 free!)
            //     while 127.0.0.2 completes HTTPS immediately with zero stall.
            let ch = sample_client_hello(&fx.client_cfg);
            let mut hs_flood = Vec::with_capacity(24);
            for _ in 0..24 {
                let mut s = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
                let _ = write_all(&mut s, &ch).await;
                hs_flood.push(s);
            }
            assert!(
                wait_until(Duration::from_secs(2), || {
                    worker_adm.in_flight_pending() == 24
                        && worker_adm.in_flight_handshakes() == TLS_CLIENT_HANDSHAKE_MAX
                        && worker_adm.available_handshakes()
                            == TLS_HANDSHAKE_MAX - TLS_CLIENT_HANDSHAKE_MAX
                })
                .await,
                "expected 24 pending and strictly 16 active handshakes, got pending={}, hs={}, avail_hs={}",
                worker_adm.in_flight_pending(),
                worker_adm.in_flight_handshakes(),
                worker_adm.available_handshakes()
            );

            // Second client IP (127.0.0.2) completes HTTPS cleanly while 127.0.0.1
            // sits at its 16 active-handshake cap!
            let sock3 = tokio::net::TcpSocket::new_v4().unwrap();
            sock3.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let tcp3 = sock3
                .connect(std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)))
                .await
                .unwrap();
            let mut tls3 = caph_tls::connect(
                tcp3,
                Arc::clone(&fx.client_cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .await
            .unwrap();
            write_all(
                &mut tls3,
                b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut out3 = Vec::new();
            while let Ok(n) = read_buf(&mut tls3, &mut out3).await {
                if n == 0 {
                    break;
                }
            }
            assert!(
                String::from_utf8_lossy(&out3).ends_with("ok"),
                "second client IP must stay unstarved when first IP hits handshake cap"
            );
            drop(tls3);

            drop(hs_flood);
            assert!(
                wait_until(Duration::from_secs(2), || {
                    worker_adm.in_flight_pending() == 0
                        && worker_adm.in_flight_handshakes() == 0
                        && worker_adm.tracked_clients() == 0
                })
                .await
            );
            listeners.stop_all();

            // 4. Bypass check: when `max_connections_per_ip off` (benchmark mode),
            //    127.0.0.1 can exceed 64 concurrent pending sockets with zero
            //    per-client tracking or refusal.
            let tls_port_off = free_port();
            let shared_off = make_tls_shared(&fx, tls_port_off, "5s");
            let workers_off = Arc::new(Workers::start(1).unwrap());
            let adm_off = workers_off.tls_admission(0);
            let mut listeners_off = Listeners::with_workers(Arc::clone(&workers_off));
            listeners_off.reconcile(&shared_off).await.unwrap();

            let mut bench_sockets = Vec::with_capacity(72);
            for _ in 0..72 {
                bench_sockets.push(
                    TcpStream::connect(("127.0.0.1", tls_port_off))
                        .await
                        .unwrap(),
                );
            }
            assert!(
                wait_until(Duration::from_secs(2), || adm_off.in_flight_pending() == 72).await,
                "max_connections_per_ip off must bypass per-client pending cap, got {}",
                adm_off.in_flight_pending()
            );
            assert_eq!(adm_off.tracked_clients(), 0);
            assert_eq!(adm_off.refused_client_pending(), 0);
            drop(bench_sockets);
            assert!(wait_until(Duration::from_secs(2), || adm_off.in_flight_pending() == 0).await);
            listeners_off.stop_all();
        });
    }

    #[test]
    fn under_pending_pressure_tightens_first_byte_peek_to_two_seconds_only() {
        block_on(async {
            // Threshold unit check: pressure starts at `in_flight_pending >= pending_limit / 2`.
            let adm_thresh = TlsAdmission::with_limits(4, 2);
            assert!(!adm_thresh.under_pending_pressure());
            let p1 = adm_thresh.try_acquire_pending().unwrap();
            assert!(!adm_thresh.under_pending_pressure());
            let p2 = adm_thresh.try_acquire_pending().unwrap();
            assert!(adm_thresh.under_pending_pressure());
            drop((p1, p2));
            assert!(!adm_thresh.under_pending_pressure());

            let fx = TempTlsFixture::new("pressure-peek");
            let shared = make_tls_shared(&fx, 8443, "3500ms");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // Subcase A: Under pending pressure (`2 / 4 >= 2`), a silent socket
            // must time out near 2s instead of waiting the full 3.5s readHeader.
            let adm_pressure_a = Arc::new(TlsAdmission::with_limits(4, 2));
            let _held_a = adm_pressure_a.try_acquire_pending().unwrap();
            let _silent_a = TcpStream::connect(addr).await.unwrap();
            let (srv_a, peer_a) = listener.accept().await.unwrap();
            let permit_a = adm_pressure_a.try_acquire_pending().unwrap();
            assert!(adm_pressure_a.under_pending_pressure());

            // Subcase B: Under pending pressure (`2 / 4 >= 2`), a socket that
            // sends a byte before 2s restores the full 3.5s readHeader deadline
            // for Stages 2 and 3 (never truncated to 2s).
            let adm_pressure_b = Arc::new(TlsAdmission::with_limits(4, 2));
            let _held_b = adm_pressure_b.try_acquire_pending().unwrap();
            let mut partial_b = TcpStream::connect(addr).await.unwrap();
            let (srv_b, peer_b) = listener.accept().await.unwrap();
            let permit_b = adm_pressure_b.try_acquire_pending().unwrap();
            assert!(adm_pressure_b.under_pending_pressure());

            // Subcase C: Below pressure (`1 / 6 < 3`), a silent socket waits
            // the full 3.5s readHeader instead of aborting at 2s.
            let adm_calm = Arc::new(TlsAdmission::with_limits(6, 2));
            let _silent_c = TcpStream::connect(addr).await.unwrap();
            let (srv_c, peer_c) = listener.accept().await.unwrap();
            let permit_c = adm_calm.try_acquire_pending().unwrap();
            assert!(!adm_calm.under_pending_pressure());

            let t0 = Instant::now();
            let task_a = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    let res = admit_and_handshake(
                        &shared,
                        srv_a,
                        peer_a,
                        8443,
                        Arc::clone(&adm_pressure_a),
                        permit_a,
                        t0,
                    )
                    .await;
                    (res.is_none(), t0.elapsed())
                }
            });
            let ch = sample_client_hello(&fx.client_cfg);
            let task_b = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    let writer = tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let _ = write_all(&mut partial_b, &ch).await;
                        // Drain ServerHello without closing early so Stage 3
                        // waits until the restored full 3.5s readHeader deadline.
                        let mut drain = Vec::new();
                        let _ = tokio::time::timeout(Duration::from_secs(5), async {
                            while read_buf(&mut partial_b, &mut drain)
                                .await
                                .is_ok_and(|n| n > 0)
                            {}
                        })
                        .await;
                    });
                    let res = admit_and_handshake(
                        &shared,
                        srv_b,
                        peer_b,
                        8443,
                        Arc::clone(&adm_pressure_b),
                        permit_b,
                        t0,
                    )
                    .await;
                    let elapsed = t0.elapsed();
                    let _ = writer.await;
                    (res.is_none(), elapsed)
                }
            });
            let task_c = tokio::spawn({
                let shared = Arc::clone(&shared);
                async move {
                    let res = admit_and_handshake(
                        &shared,
                        srv_c,
                        peer_c,
                        8443,
                        Arc::clone(&adm_calm),
                        permit_c,
                        t0,
                    )
                    .await;
                    (res.is_none(), t0.elapsed())
                }
            });

            let (none_a, dur_a) = task_a.await.unwrap();
            let (none_b, dur_b) = task_b.await.unwrap();
            let (none_c, dur_c) = task_c.await.unwrap();
            assert!(none_a && none_b && none_c);
            assert!(
                dur_a >= Duration::from_millis(1800) && dur_a < Duration::from_millis(2700),
                "silent socket under pressure must time out near 2s, got {dur_a:?}"
            );
            assert!(
                dur_b >= Duration::from_millis(3200) && dur_b < Duration::from_millis(4500),
                "active partial handshake under pressure must keep full 3.5s deadline, got {dur_b:?}"
            );
            assert!(
                dur_c >= Duration::from_millis(3200) && dur_c < Duration::from_millis(4500),
                "calm silent socket must wait full 3.5s deadline, got {dur_c:?}"
            );
        });
    }

    #[test]
    fn bind_pending_client_returns_exact_enforced_pressure_cap_on_128_boundary() {
        let adm = TlsAdmission::new();
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let quota = TlsClientQuota::from_per_client_limit(ip, Some(512), false).unwrap();

        // Hold 32 client permits + 95 other permits = 127 in flight (1 below
        // the 128 pressure threshold).
        let mut client_permits = Vec::with_capacity(TLS_CLIENT_PENDING_MAX);
        for _ in 0..TLS_CLIENT_PENDING_MAX {
            client_permits.push(adm.try_acquire_pending_for(Some(quota)).unwrap());
        }
        let other_permits: Vec<_> = (0..(127 - TLS_CLIENT_PENDING_MAX))
            .map(|_| adm.try_acquire_pending().unwrap())
            .collect();
        assert_eq!(adm.in_flight_pending(), 127);
        assert!(!adm.under_pending_pressure());

        // Acquiring the 128th worker permit crosses the pressure threshold:
        // `bind_pending_client` enforces `TLS_CLIENT_PENDING_MAX` (32) and must
        // return `Err(32)` rather than recomputing 64 after dropping `permit`.
        let mut boundary_permit = adm.try_acquire_pending().unwrap();
        assert_eq!(adm.in_flight_pending(), 128);
        assert!(adm.under_pending_pressure());
        let err_cap = adm
            .bind_pending_client(&mut boundary_permit, quota)
            .expect_err("33rd pending socket from same client must be refused on 128 boundary");
        assert_eq!(err_cap, TLS_CLIENT_PENDING_MAX);
        drop(boundary_permit);
        assert_eq!(adm.in_flight_pending(), 127);
        assert_eq!(
            adm.effective_client_pending_max(quota),
            TLS_CLIENT_PENDING_BURST_MAX
        );
        adm.record_client_pending_refused(quota.client, err_cap);
        assert_eq!(adm.refused_client_pending(), 1);

        drop((client_permits, other_permits));
        assert_eq!(adm.in_flight_pending(), 0);
        assert_eq!(adm.tracked_clients(), 0);
    }

    #[test]
    fn small_swarm_one_byte_tls_stall_stays_in_stage1_and_clears_under_pressure() {
        block_on(async {
            let fx = TempTlsFixture::new("swarm-1byte");
            let tls_port = free_port();
            let http_redirect_port = free_port();
            let cfg = caph_config::load_str(
                "Caphfile",
                &format!(
                    "{{\n  access_log off\n  http_port {http_redirect_port}\n  max_connections_per_ip 512\n  timeouts {{\n    readHeader 6s\n  }}\n}}\n\
                     https://localhost:{tls_port} {{\n  tls {} {}\n  respond /ok \"ok\"\n}}\n",
                    fx.cert_path.display(),
                    fx.key_path.display()
                ),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(cfg).unwrap();
            let workers = Arc::new(Workers::start(1).unwrap());
            let worker_adm = workers.tls_admission(0);
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // 8 distinct IPs (127.0.0.1..=127.0.0.8) x 16 sockets each = 128
            // one-byte (`0x16`) stalled sockets (previously filled 128/128
            // `TLS_HANDSHAKE_MAX` for the full `readHeader`).
            let t0 = Instant::now();
            let mut swarm = Vec::with_capacity(128);
            for oct in 1u8..=8 {
                let bind_addr: std::net::SocketAddr = ([127, 0, 0, oct], 0).into();
                for _ in 0..16 {
                    let sock = tokio::net::TcpSocket::new_v4().unwrap();
                    sock.bind(bind_addr).unwrap();
                    let mut tcp = sock
                        .connect(std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)))
                        .await
                        .unwrap();
                    write_all(&mut tcp, &[0x16]).await.unwrap();
                    swarm.push(tcp);
                }
            }

            assert!(
                wait_until(Duration::from_secs(2), || {
                    worker_adm.in_flight_pending() == 128
                })
                .await,
                "all 128 one-byte sockets must enter Stage 1 pending, got {}",
                worker_adm.in_flight_pending()
            );
            // Allow Stage 1 tasks to process the single `0x16` byte and confirm
            // ZERO sockets crossed into Stage 2 active handshakes!
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                worker_adm.in_flight_handshakes(),
                0,
                "one-byte 0x16 swarm must stay in Stage 1 with 0 active handshakes"
            );
            assert!(worker_adm.under_pending_pressure());

            // 9th distinct IP (127.0.0.9) completes a real TLS handshake + HTTPS
            // request immediately with zero stall while the 128-socket swarm sits
            // in Stage 1.
            let t_honest = Instant::now();
            let sock9 = tokio::net::TcpSocket::new_v4().unwrap();
            sock9.bind("127.0.0.9:0".parse().unwrap()).unwrap();
            let tcp9 = sock9
                .connect(std::net::SocketAddr::from(([127, 0, 0, 1], tls_port)))
                .await
                .unwrap();
            let mut tls9 = tokio::time::timeout(
                Duration::from_secs(1),
                caph_tls::connect(
                    tcp9,
                    Arc::clone(&fx.client_cfg),
                    ServerName::try_from("localhost").unwrap(),
                ),
            )
            .await
            .expect("9th IP TLS handshake must never stall behind 1-byte swarm")
            .unwrap();
            write_all(
                &mut tls9,
                b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut out9 = Vec::new();
            while let Ok(n) = read_buf(&mut tls9, &mut out9).await {
                if n == 0 {
                    break;
                }
            }
            assert!(
                String::from_utf8_lossy(&out9).ends_with("ok"),
                "unexpected 9th IP reply: {}",
                String::from_utf8_lossy(&out9)
            );
            assert!(
                t_honest.elapsed() < Duration::from_secs(1),
                "9th IP request took {:?}",
                t_honest.elapsed()
            );
            drop(tls9);

            // All 128 one-byte sockets must time out under the 2s pressure cap
            // (well before the 6s `readHeader`) without us dropping `swarm`.
            assert!(
                wait_until(Duration::from_millis(3200), || {
                    worker_adm.in_flight_pending() == 0
                        && worker_adm.in_flight_handshakes() == 0
                        && worker_adm.tracked_clients() == 0
                })
                .await,
                "one-byte swarm must time out under 2s pressure cap, still pending={}, hs={}",
                worker_adm.in_flight_pending(),
                worker_adm.in_flight_handshakes()
            );
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "pressure eviction took {:?}, expected ~2s (< 6s readHeader)",
                t0.elapsed()
            );
            drop(swarm);
            listeners.stop_all();
        });
    }

    #[test]
    fn peer_tls_notifier_wakes_without_stale_snapshot_toctou() {
        use std::sync::atomic::AtomicBool;
        use std::task::{Wake, Waker};

        struct FlagWaker(AtomicBool);
        impl Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // 1. Deterministic check: permit release wakes a registered peer waiter
        //    EVEN when another permit was free before drop (no stale `was_empty`
        //    snapshot can suppress the notification), and waiter count drops to 0.
        let notifier = Arc::new(PeerTlsNotifier::new());
        let adm = Arc::new(TlsAdmission::with_limits(2, 1));
        adm.attach_peer_notify(Arc::clone(&notifier));

        let p1 = adm.try_acquire_pending().unwrap();
        assert_eq!(adm.available_pending(), 1);
        let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        let mut waiter = notifier.register_waiter(&mut cx);
        assert_eq!(notifier.waiter_count(), 1);

        // Even with 1 permit still available (previously `was_empty == false`),
        // dropping `p1` wakes the registered peer waiter immediately.
        drop(p1);
        assert!(
            flag.0.load(Ordering::SeqCst),
            "permit release must wake registered peer waiter without relying on stale pre-release snapshot"
        );

        // Re-arming consumes the previous wake and catches subsequent releases
        // (simulating both permit release and handoff channel drain).
        flag.0.store(false, Ordering::SeqCst);
        waiter.poll_arm(&mut cx);
        notifier.notify_capacity_released();
        assert!(
            flag.0.load(Ordering::SeqCst),
            "re-armed PeerTlsWaiter must wake on subsequent handoff drain notification"
        );
        drop(waiter);
        assert_eq!(notifier.waiter_count(), 0);

        // 1b. Deterministic Tokio `notify_waiters()`-before-first-poll race:
        //     prove that an `OwnedNotified` created BEFORE `notify_waiters()`
        //     returns `Ready` on first poll, while `arm_pending` + `poll_arm`
        //     ALWAYS leave a genuinely `Pending` future that wakes on a
        //     subsequent release even when another waiter already keeps
        //     `waiters > 0`.
        {
            let existing_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
            let existing_waker = Waker::from(Arc::clone(&existing_flag));
            let mut existing_cx = Context::from_waker(&existing_waker);
            let _existing_waiter = notifier.register_waiter(&mut existing_cx);
            assert_eq!(notifier.waiter_count(), 1);

            // Simulate the exact race: future created, then `notify_waiters()`
            // fires BEFORE first poll -> raw `OwnedNotified` returns Ready!
            let mut pre_notified = Box::pin(Arc::clone(&notifier.notify).notified_owned());
            notifier.notify_capacity_released();
            assert!(
                pre_notified.as_mut().poll(&mut cx).is_ready(),
                "sanity: Tokio completes unpolled OwnedNotified created before notify_waiters()"
            );

            // Now arm via `arm_pending` (and `PeerTlsWaiter::poll_arm` starting
            // from that pre-completed future): it MUST install a genuinely
            // `Pending` future that wakes on the NEXT capacity release.
            let mut raced_waiter = PeerTlsWaiter {
                notifier: Arc::clone(&notifier),
                notified: pre_notified,
            };
            notifier.waiters.fetch_add(1, Ordering::SeqCst);
            flag.0.store(false, Ordering::SeqCst);
            raced_waiter.poll_arm(&mut cx);
            assert!(
                !flag.0.load(Ordering::SeqCst),
                "freshly re-armed future should be Pending, not spuriously woken"
            );
            notifier.notify_capacity_released();
            assert!(
                flag.0.load(Ordering::SeqCst),
                "re-armed PeerTlsWaiter must wake on subsequent release after racing notify_waiters()"
            );
            drop(raced_waiter);
            drop(_existing_waiter);
            assert_eq!(notifier.waiter_count(), 0);
        }

        // 2. Concurrent multi-thread Dekker stress across 400 cycles proving
        //    zero lost wakeups between permit/slot releases and waiter registration.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let notifier = Arc::new(PeerTlsNotifier::new());
            let adm = Arc::new(TlsAdmission::with_limits(2, 1));
            adm.attach_peer_notify(Arc::clone(&notifier));
            for _ in 0..400 {
                let p_a = adm.try_acquire_pending().unwrap();
                let p_b = adm.try_acquire_pending().unwrap();
                let releaser = std::thread::spawn(move || {
                    drop(p_a);
                    drop(p_b);
                });
                let got = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut waiter: Option<PeerTlsWaiter> = None;
                    std::future::poll_fn(|cx| {
                        if let Some(p) = adm.try_acquire_pending() {
                            waiter = None;
                            return Poll::Ready(p);
                        }
                        match waiter.as_mut() {
                            Some(w) => w.poll_arm(cx),
                            None => waiter = Some(notifier.register_waiter(cx)),
                        }
                        if let Some(p) = adm.try_acquire_pending() {
                            waiter = None;
                            return Poll::Ready(p);
                        }
                        Poll::Pending
                    })
                    .await
                })
                .await
                .expect("concurrent permit release must never lose peer wakeup");
                drop(got);
                releaser.join().unwrap();
            }
            assert_eq!(notifier.waiter_count(), 0);
            assert_eq!(adm.available_pending(), 2);
        });
    }
}
