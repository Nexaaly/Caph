//! Two-stage per-worker admission control for TLS handshakes.
//!
//! One `Arc<TlsAdmission>` is instantiated per worker thread (never global
//! across workers) and shared across all TLS listeners running on that worker,
//! or across fallback `accept_on` listeners sharing the same non-worker
//! runtime.
//!
//! Stage 1 (`pending`, cap [`TLS_PENDING_MAX`]) bounds accepted TCP sockets
//! that have not yet finished a TLS handshake, including silent sockets
//! waiting for a first client byte via non-consuming TCP `MSG_PEEK`.
//!
//! Stage 2 (`handshakes`, cap [`TLS_HANDSHAKE_MAX`]) bounds concurrent active
//! `rustls::ServerConnection` handshakes after at least one byte has arrived,
//! capping both handshake CPU queue depth and active rustls state memory.
//!
//! Both permits drop before ALPN dispatch to HTTP/2 or HTTP/1.1, so
//! established connections hold zero TLS admission permits.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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

/// Linear RAII permit representing one accepted, unfinished TLS connection in
/// Stage 1 (`pending`). Dropping it releases the permit immediately.
#[derive(Debug)]
pub struct TlsPendingPermit {
    _permit: OwnedSemaphorePermit,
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
}

impl fmt::Debug for TlsAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsAdmission")
            .field("pending_limit", &self.pending_limit)
            .field("available_pending", &self.available_pending())
            .field("handshake_limit", &self.handshake_limit)
            .field("available_handshakes", &self.available_handshakes())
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
        }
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

    /// Lock-free fast path for Stage 1 permit reservation before `poll_accept`.
    #[inline]
    pub fn try_acquire_pending(&self) -> Option<TlsPendingPermit> {
        Arc::clone(&self.pending)
            .try_acquire_owned()
            .ok()
            .map(|_permit| TlsPendingPermit { _permit })
    }

    /// Returns a `Send + 'static` future that resolves with one Stage 1 permit
    /// as soon as capacity returns.
    pub fn acquire_pending_owned(
        &self,
    ) -> impl Future<Output = Option<TlsPendingPermit>> + Send + 'static {
        let sem = Arc::clone(&self.pending);
        async move {
            sem.acquire_owned()
                .await
                .ok()
                .map(|_permit| TlsPendingPermit { _permit })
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
        StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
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
                // Send 1 byte so Stage 1 peek completes and task parks on Stage 2.
                write_all(&mut client, &[0x16]).await.unwrap();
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
                // Incomplete TLS record header: rustls waits for remaining record bytes.
                write_all(&mut partial, &[0x16, 0x03, 0x01, 0x00, 0x40])
                    .await
                    .unwrap();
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

            // Saturate active handshakes (1/1) with an incomplete ClientHello
            // plus saturate remaining pending slots (3/3) and queue 8 more
            // connections in the TLS listen backlog.
            let mut active_staller = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
            write_all(&mut active_staller, &[0x16, 0x03, 0x01, 0x00, 0x40])
                .await
                .unwrap();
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

                let driver = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    // Send incomplete TLS record header to exit Stage 1 and
                    // enter Stage 2, then pause in Stage 3 once admitted.
                    write_all(&mut client, &[0x16, 0x03, 0x01, 0x00, 0x40])
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    drop(held_active);
                    // Keep client open until server aborts at deadline.
                    let mut drain = Vec::new();
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        read_buf(&mut client, &mut drain),
                    )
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
                })
                .await,
                "expected 6 per-IP refusals, got {}",
                shared.admission.stats().refused_per_client
            );
            assert_eq!(
                adm.in_flight_pending(),
                2,
                "refused TLS accepts must never leak TlsPendingPermit"
            );
            assert_eq!(adm.available_pending(), 6);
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
}
