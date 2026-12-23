//! Plain HTTP/1.x sockets between request bursts. One supervised poller per
//! worker owns shared state; a parked socket holds no task or request future.
//! Two tiers: warm sockets (`idle_warm.rs`) keep their Tokio registration for
//! a cheap wake; cold ones sit in the registry's own level-triggered one-shot
//! epoll with an indexed deadline heap (`idle_store.rs`) that inspects only its
//! root. Level triggering preserves bytes racing the Tokio/epoll handoff, and
//! the poller sleeps until the earliest deadline or its heartbeat.
//! Shutdown closes parked sockets (RFC 9112 section 9.6); active requests drain.

#[cfg(feature = "idle-profile")]
#[path = "idle_profile.rs"]
mod profile;
#[path = "idle_store.rs"]
mod store;
#[path = "idle_warm.rs"]
mod warm;

use crate::{
    admission::Admitted,
    conn::deadline_after,
    runtime::Shared,
    server::ConnGuard,
    supervise::{LOOP_BUDGET, TICK, supervise},
};
use caph_http::buf::RecvBuf;
use caph_sys::{Epoll, EpollEvent};
use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use store::Store;
use tokio::{io::unix::AsyncFd, net::TcpStream};
pub(crate) use warm::WARM_FOR;
use warm::WarmSet;

struct Idle {
    stream: std::net::TcpStream,
    admitted: Admitted,
    // Milliseconds relative to the worker epoch, rounded up (never early).
    deadline: u64,
    heap_index: u32,
    port: u16,
}

/// Cold parked entries paired with their RAII connection guards and cached
/// local listening port, so dropping the registry or unwinding during wake
/// always decrements `Shared::connections` and resuming skips `getsockname`.
#[derive(Default)]
struct ColdPool {
    store: Store,
    guards: Vec<Option<(ConnGuard, u16)>>,
}

impl ColdPool {
    fn insert(&mut self, entry: Idle) -> u32 {
        self.store.insert(entry)
    }

    fn put_guard(&mut self, index: u32, conn: ConnGuard, local_port: u16) {
        let slot = index as usize;
        if slot >= self.guards.len() {
            self.guards.resize_with(slot + 1, || None);
        }
        debug_assert!(self.guards[slot].is_none());
        self.guards[slot] = Some((conn, local_port));
    }

    fn remove_unarmed(&mut self, index: u32) -> Option<Idle> {
        self.store.remove(index)
    }

    fn remove(&mut self, index: u32) -> Option<(Idle, ConnGuard, u16)> {
        let entry = self.store.remove(index)?;
        let (conn, local_port) = self.guards[index as usize]
            .take()
            .expect("occupied cold slot has a connection guard");
        Some((entry, conn, local_port))
    }

    fn first(&self) -> Option<(u32, u64)> {
        self.store.first()
    }

    fn len(&self) -> usize {
        self.store.slots.iter().flatten().count()
    }
}

struct Registry {
    epoll: AsyncFd<Epoll>,
    shared: Arc<Shared>,
    epoch: Instant,
    idle: Mutex<ColdPool>,
    warm: Mutex<WarmSet>,
    // Warm sockets reported readable by their wakers: (index, generation).
    woken: Mutex<Vec<(u32, u32)>>,
    warm_ready: tokio::sync::Notify,
    // A park that became the earliest deadline: the poller sleeps until the
    // earliest deadline and must shorten that sleep.
    earlier: tokio::sync::Notify,
    #[cfg(feature = "idle-profile")]
    profile: Arc<profile::Profile>,
}

fn task_name(worker: Option<usize>) -> String {
    match worker {
        Some(i) => format!("plain idle sockets w{i}"),
        None => "plain idle sockets".to_owned(),
    }
}

thread_local! {
    static REGISTRY: RefCell<Weak<Registry>> = const { RefCell::new(Weak::new()) };
}

// Every worker's registry, for counting across threads (never on a hot path).
static REGISTRIES: Mutex<Vec<Weak<Registry>>> = Mutex::new(Vec::new());

/// How a quiet connection parks.
pub(crate) struct Park {
    /// Its idle deadline, set when its last response completed.
    pub(crate) deadline: Instant,
    /// It already holds a disarmed registration in the registry epoll.
    pub(crate) cold: bool,
    /// Its rhythm says it will likely be back within [`WARM_FOR`].
    pub(crate) warm: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn park(
    stream: TcpStream,
    shared: Arc<Shared>,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    admitted: Admitted,
    conn: ConnGuard,
    park: Park,
) {
    // A shutdown may start during the quiet window or before this poller exists.
    if shared.is_shutting_down() {
        return;
    }
    REGISTRY.with(|slot| {
        let mut slot = slot.borrow_mut();
        let current = slot.upgrade().filter(|r| Arc::ptr_eq(&r.shared, &shared));
        let registry = match current {
            Some(registry) => registry,
            None => {
                let epoll = match Epoll::new().and_then(AsyncFd::new) {
                    Ok(epoll) => epoll,
                    Err(e) => {
                        caph_obs::warn!("idle epoll creation failed: {e}");
                        return;
                    }
                };
                let registry = Arc::new(Registry {
                    epoll,
                    shared: Arc::clone(&shared),
                    epoch: Instant::now(),
                    idle: Mutex::new(ColdPool::default()),
                    warm: Mutex::new(WarmSet::default()),
                    woken: Mutex::new(Vec::new()),
                    warm_ready: tokio::sync::Notify::new(),
                    earlier: tokio::sync::Notify::new(),
                    #[cfg(feature = "idle-profile")]
                    profile: Arc::new(profile::Profile::new()),
                });
                let for_task = Arc::clone(&registry);
                supervise(
                    task_name(crate::workers::current()),
                    LOOP_BUDGET,
                    move |beat| {
                        let registry = Arc::clone(&for_task);
                        async move { registry.run(beat).await }
                    },
                );
                *slot = Arc::downgrade(&registry);
                let mut all = REGISTRIES.lock().unwrap();
                all.retain(|r| r.strong_count() > 0);
                all.push(Arc::downgrade(&registry));
                registry
            }
        };
        // Warm only with its deadline beyond the warm period: cooling, in park
        // order, then hands every deadline to the cold tier's heap.
        let warm = park.warm
            && park
                .deadline
                .checked_duration_since(Instant::now())
                .is_some_and(|left| left >= WARM_FOR);
        if warm {
            registry.park_warm(stream, admitted, conn, peer, port, local_port, park);
            return;
        }
        if let Ok(stream) = stream.into_std() {
            registry.park_cold(stream, admitted, conn, peer, port, local_port, park);
        }
    });
}

/// Warm and cold parked plain sockets across `shared`'s workers, for tests
/// and status reports (a scan, not for hot paths).
pub fn parked(shared: &Arc<Shared>) -> (usize, usize) {
    let all = REGISTRIES.lock().unwrap();
    let mut counts = (0, 0);
    for registry in all.iter().filter_map(Weak::upgrade) {
        if Arc::ptr_eq(&registry.shared, shared) {
            counts.0 += registry.warm.lock().unwrap().len();
            counts.1 += registry.idle.lock().unwrap().len();
        }
    }
    counts
}

/// What ended one wait of the idle poller.
enum Wake<T> {
    Readable(io::Result<T>),
    Due,
    Warm,
    Earlier,
    Stopping,
}

impl Registry {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    #[allow(clippy::too_many_arguments)]
    fn park_cold(
        &self,
        stream: std::net::TcpStream,
        admitted: Admitted,
        conn: ConnGuard,
        _peer: SocketAddr,
        port: u16,
        local_port: u16,
        park: Park,
    ) {
        let duration = park.deadline.saturating_duration_since(self.epoch);
        let ticks = duration.as_millis().saturating_add(u128::from(
            !duration.subsec_nanos().is_multiple_of(1_000_000),
        ));
        let entry = Idle {
            stream,
            admitted,
            port,
            deadline: ticks.min(u128::from(u64::MAX)) as u64,
            heap_index: 0,
        };
        let fd = entry.stream.as_raw_fd();
        let mut idle = self.idle.lock().unwrap();
        // Re-check under the lock so a concurrent shutdown drain on a
        // multi-threaded runtime cannot exit before this entry is inserted.
        if self.shared.is_shutting_down() {
            return;
        }
        let index = idle.insert(entry);
        #[cfg(feature = "idle-profile")]
        self.profile.park(index, _peer);
        // A socket that parked here before keeps its disarmed registration.
        let epoll = self.epoll.get_ref();
        let armed = match park.cold {
            true => match epoll.rearm_token(fd, u64::from(index)) {
                // Parked in an earlier registry (another configuration).
                Err(e) if e.raw_os_error() == Some(2) => epoll.add_token(fd, u64::from(index)),
                armed => armed,
            },
            false => epoll.add_token(fd, u64::from(index)),
        };
        if let Err(e) = armed {
            caph_obs::warn!("idle epoll registration failed: {e}");
            #[cfg(feature = "idle-profile")]
            self.profile.discard(index);
            drop(idle.remove_unarmed(index));
            return;
        }
        idle.put_guard(index, conn, local_port);
        if idle.first().is_some_and(|(first, _)| first == index) {
            // Usually the first park into an empty registry: with one idle
            // timeout, later parks have later deadlines.
            self.earlier.notify_one();
        }
    }

    #[cfg(feature = "idle-profile")]
    fn report_profile(&self) {
        self.profile.report();
        let (slots, capacity) = {
            let idle = self.idle.lock().unwrap();
            (
                idle.store.slots.iter().filter(|s| s.is_some()).count(),
                idle.store.slots.capacity(),
            )
        };
        println!(
            "idle-registry slots={slots} capacity={capacity} record={} slot={}",
            std::mem::size_of::<Idle>(),
            std::mem::size_of::<Option<Idle>>()
        );
    }

    /// Starts an active task for a resumed socket.
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        port: u16,
        local_port: u16,
        admitted: Admitted,
        conn: ConnGuard,
        resumed: crate::server::Resumed,
    ) {
        let shared = Arc::clone(&self.shared);
        // A connection future is kilobytes: spawning it moves it into the
        // task and finishing overwrites it again, per wake. Spawn only its
        // arguments and box it once there.
        tokio::spawn(async move {
            let serve = crate::server::serve_plain(
                shared,
                stream,
                peer,
                port,
                local_port,
                admitted,
                conn,
                Some(resumed),
            );
            Box::pin(serve).await
        });
    }

    async fn run(&self, beat: caph_obs::tasks::Heartbeat) {
        let mut events = [EpollEvent::default(); 256];
        let mut ready = Vec::new();
        let mut shutdown = self.shared.shutdown_signal();
        // One timer, moved only when the earliest deadline changes: a new
        // timer that is the worker's earliest would wake the runtime driver.
        let mut timer = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::now()));
        let mut armed: Option<tokio::time::Instant> = None;
        // The notify and watch waits also live across iterations: creating
        // and dropping them for every wake cost more than the wake itself.
        let mut earlier = std::pin::pin!(self.earlier.notified());
        let mut warm_ready = std::pin::pin!(self.warm_ready.notified());
        let mut stopping = std::pin::pin!(shutdown.changed());
        let mut stopping_live = true;
        // The supervisor counts a task silent past its budget as stuck, and a
        // stuck task stops the systemd watchdog: beat even with nothing parked.
        let mut beat_at = tokio::time::Instant::now() + TICK;
        #[cfg(feature = "idle-profile")]
        let mut next_profile = Instant::now();
        loop {
            beat.beat();
            #[cfg(feature = "idle-profile")]
            if Instant::now() >= next_profile {
                self.report_profile();
                next_profile = Instant::now() + Duration::from_secs(2);
            }
            if self.shared.is_shutting_down() {
                self.close_all_warm();
                let mut idle = self.idle.lock().unwrap();
                while let Some((index, _)) = idle.first() {
                    #[cfg(feature = "idle-profile")]
                    self.profile.discard(index);
                    drop(idle.remove(index));
                }
                drop(idle);
                #[cfg(feature = "idle-profile")]
                self.profile.report();
                return;
            }
            // Sleep until the earliest deadline, not on a fixed tick: an idle
            // worker wakes only when a parked socket is ready or due.
            let expiry = self
                .idle
                .lock()
                .unwrap()
                .first()
                .map(|(_, at)| deadline_after(self.epoch, Duration::from_millis(at)));
            let cooling = self.warm.lock().unwrap().next_cooling();
            let now = tokio::time::Instant::now();
            if now >= beat_at {
                beat_at = now + TICK;
            }
            let due = [expiry, cooling]
                .into_iter()
                .flatten()
                .map(tokio::time::Instant::from_std)
                .fold(beat_at, tokio::time::Instant::min);
            #[cfg(feature = "idle-profile")]
            let due = due.min(tokio::time::Instant::from_std(next_profile));
            let due = Some(due);
            // With nothing parked the timer keeps its old deadline (one late,
            // harmless wake) rather than becoming the next park's new timer.
            if let Some(at) = due
                && armed != due
            {
                timer.as_mut().reset(at);
                armed = due;
            }
            // Readiness, notify and watch waiting are cancel-safe: none consumes
            // data or removes a socket until the synchronous processing below.
            let mut readable = std::pin::pin!(self.epoll.readable());
            let wake = std::future::poll_fn(|cx| {
                use std::task::Poll;
                if let Poll::Ready(ready) = readable.as_mut().poll(cx) {
                    return Poll::Ready(Wake::Readable(ready));
                }
                if armed.is_some() && timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Due);
                }
                if warm_ready.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Warm);
                }
                if earlier.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Earlier);
                }
                if stopping_live && stopping.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Stopping);
                }
                Poll::Pending
            })
            .await;
            let mut interest = match wake {
                Wake::Readable(Ok(interest)) => Some(interest),
                Wake::Readable(Err(e)) => {
                    caph_obs::warn!("idle epoll readiness failed: {e}");
                    None
                }
                Wake::Due => {
                    // Fired: re-arm next time even if the deadline repeats.
                    armed = None;
                    None
                }
                Wake::Warm => {
                    // Warm sockets are Tokio's: the registry epoll has nothing.
                    warm_ready.set(self.warm_ready.notified());
                    self.tend_warm();
                    continue;
                }
                Wake::Earlier => {
                    earlier.set(self.earlier.notified());
                    continue;
                }
                Wake::Stopping => {
                    // Checked at the top; a completed wait is never polled again.
                    stopping_live = false;
                    continue;
                }
            };
            self.tend_warm();
            let mut epoll_error = false;
            {
                let mut idle = self.idle.lock().unwrap();
                // Drain only after the epoll fd reported readiness: a timer
                // wake with nothing ready would cost an epoll_wait for nothing.
                while interest.is_some() {
                    let count = match self.epoll.get_ref().wait(&mut events, 0) {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            caph_obs::warn!("idle epoll wait failed: {e}");
                            epoll_error = true;
                            break;
                        }
                    };
                    if count == 0 {
                        break;
                    }
                    let drained = count < events.len();
                    for event in &events[..count] {
                        if let Some((entry, conn, local_port)) = idle.remove(event.token() as u32) {
                            #[cfg(feature = "idle-profile")]
                            let trace = self.profile.wake(event.token() as u32, {
                                let mut byte = [0];
                                match entry.stream.peek(&mut byte) {
                                    Ok(0) => "eof",
                                    Ok(_) => "data",
                                    Err(_) => "error",
                                }
                            });
                            // The one-shot event disarmed the registration; it
                            // stays for the next park (re-armed, not re-added).
                            #[cfg(feature = "idle-profile")]
                            ready.push((entry, conn, local_port, trace));
                            #[cfg(not(feature = "idle-profile"))]
                            ready.push((entry, conn, local_port));
                        }
                    }
                    // A short batch emptied the ready list; a later event
                    // raises the epoll fd's readiness again.
                    if drained {
                        break;
                    }
                }
                let now = self.now();
                // Only the earliest deadline is inspected, even with no traffic.
                while let Some((index, at)) = idle.first() {
                    if at > now {
                        break;
                    }
                    #[cfg(feature = "idle-profile")]
                    self.profile.discard(index);
                    drop(idle.remove(index));
                }
            }
            if !epoll_error && let Some(interest) = interest.as_mut() {
                interest.clear_ready();
            }
            for item in ready.drain(..) {
                #[cfg(feature = "idle-profile")]
                let (entry, conn, local_port, trace) = item;
                #[cfg(not(feature = "idle-profile"))]
                let (entry, conn, local_port) = item;
                if self.shared.is_shutting_down() || entry.deadline <= self.now() {
                    drop((entry, conn));
                    continue;
                }
                // Epoll reported the socket readable: read the request now, so
                // its task parses at once instead of waiting a runtime turn for
                // readiness of the new registration. A closed peer ends here.
                let mut buf = RecvBuf::default();
                match buf.read_with(|data| {
                    loop {
                        match caph_sys::recv_spare(entry.stream.as_raw_fd(), data) {
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            other => return other,
                        }
                    }
                }) {
                    Ok(0) => {
                        drop((entry, conn));
                        continue;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        drop((entry, conn));
                        continue;
                    }
                }
                // Peer data is kernel-owned while parked, not 32 bytes per record.
                let peer = match entry.stream.peer_addr() {
                    Ok(peer) => peer,
                    Err(_) => {
                        drop((entry, conn));
                        continue;
                    }
                };
                match TcpStream::from_std(entry.stream) {
                    Ok(stream) => {
                        let resumed = crate::server::Resumed {
                            parked_until: deadline_after(
                                self.epoch,
                                Duration::from_millis(entry.deadline),
                            ),
                            cold: true,
                            buf,
                        };
                        #[cfg(feature = "idle-profile")]
                        {
                            let shared = Arc::clone(&self.shared);
                            let (port, admitted) = (entry.port, entry.admitted);
                            tokio::spawn(self.profile.wrap(trace, async move {
                                let serve = crate::server::serve_plain(
                                    shared,
                                    stream,
                                    peer,
                                    port,
                                    local_port,
                                    admitted,
                                    conn,
                                    Some(resumed),
                                );
                                Box::pin(serve).await
                            }));
                        }
                        #[cfg(not(feature = "idle-profile"))]
                        self.spawn(
                            stream,
                            peer,
                            entry.port,
                            local_port,
                            entry.admitted,
                            conn,
                            resumed,
                        );
                    }
                    Err(e) => {
                        caph_obs::warn!("idle socket re-registration failed: {e}");
                        drop(conn);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex, atomic::Ordering},
        time::{Duration, Instant},
    };

    use caph_sys::Epoll;
    use tokio::{
        io::unix::AsyncFd,
        net::{TcpListener, TcpStream},
    };

    use super::{ColdPool, Park, Registry, WARM_FOR, task_name};
    use crate::{admission::Caps, runtime::Shared, server::ConnGuard};

    fn test_shared() -> Arc<Shared> {
        let config = caph_config::load_str(
            "Caphfile",
            "{\n  access_log off\n}\nhttp://localhost:8080 {\n  respond \"ok\"\n}\n",
            &|_| None,
        )
        .unwrap();
        Shared::new(config).unwrap()
    }

    fn new_registry(shared: &Arc<Shared>) -> Arc<Registry> {
        Arc::new(Registry {
            epoll: AsyncFd::new(Epoll::new().unwrap()).unwrap(),
            shared: Arc::clone(shared),
            epoch: Instant::now(),
            idle: Mutex::new(ColdPool::default()),
            warm: Mutex::new(super::WarmSet::default()),
            woken: Mutex::new(Vec::new()),
            warm_ready: tokio::sync::Notify::new(),
            earlier: tokio::sync::Notify::new(),
            #[cfg(feature = "idle-profile")]
            profile: Arc::new(super::profile::Profile::new()),
        })
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[test]
    fn task_name_includes_worker_index_when_present() {
        assert_eq!(task_name(Some(0)), "plain idle sockets w0");
        assert_eq!(task_name(Some(3)), "plain idle sockets w3");
        assert_eq!(task_name(None), "plain idle sockets");
    }

    #[test]
    fn dropping_registry_with_warm_and_cold_entries_releases_counts() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let registry = new_registry(&shared);
            let caps = Caps {
                total: 16,
                per_client: None,
            };

            let (_c1, s1) = pair().await;
            let peer1 = s1.peer_addr().unwrap();
            let adm1 = shared.admission.admit(peer1.ip(), caps, false).unwrap();
            let conn1 = ConnGuard::new(Arc::clone(&shared));
            registry.park_warm(
                s1,
                adm1,
                conn1,
                peer1,
                8080,
                8080,
                Park {
                    deadline: Instant::now() + WARM_FOR + Duration::from_secs(10),
                    cold: false,
                    warm: true,
                },
            );

            let (_c2, s2) = pair().await;
            let peer2 = s2.peer_addr().unwrap();
            let adm2 = shared.admission.admit(peer2.ip(), caps, false).unwrap();
            let conn2 = ConnGuard::new(Arc::clone(&shared));
            registry.park_cold(
                s2.into_std().unwrap(),
                adm2,
                conn2,
                peer2,
                8080,
                8080,
                Park {
                    deadline: Instant::now() + Duration::from_secs(10),
                    cold: false,
                    warm: false,
                },
            );

            assert_eq!(shared.connections.load(Ordering::Relaxed), 2);
            assert_eq!(shared.admission.open(), 2);
            assert_eq!(registry.warm.lock().unwrap().len(), 1);
            assert_eq!(registry.idle.lock().unwrap().len(), 1);

            drop(registry);
            assert_eq!(
                shared.connections.load(Ordering::Relaxed),
                0,
                "dropping Registry must release every parked ConnGuard"
            );
            assert_eq!(shared.admission.open(), 0);
        });
    }

    #[test]
    fn parking_after_shutdown_drops_guards_without_storing_entries() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let shared = test_shared();
            let registry = new_registry(&shared);
            let caps = Caps {
                total: 16,
                per_client: None,
            };
            shared.begin_shutdown();

            let (_c1, s1) = pair().await;
            let peer1 = s1.peer_addr().unwrap();
            let adm1 = shared.admission.admit(peer1.ip(), caps, false).unwrap();
            let conn1 = ConnGuard::new(Arc::clone(&shared));
            registry.park_warm(
                s1,
                adm1,
                conn1,
                peer1,
                8080,
                8080,
                Park {
                    deadline: Instant::now() + WARM_FOR + Duration::from_secs(10),
                    cold: false,
                    warm: true,
                },
            );

            let (_c2, s2) = pair().await;
            let peer2 = s2.peer_addr().unwrap();
            let adm2 = shared.admission.admit(peer2.ip(), caps, false).unwrap();
            let conn2 = ConnGuard::new(Arc::clone(&shared));
            registry.park_cold(
                s2.into_std().unwrap(),
                adm2,
                conn2,
                peer2,
                8080,
                8080,
                Park {
                    deadline: Instant::now() + Duration::from_secs(10),
                    cold: false,
                    warm: false,
                },
            );

            assert_eq!(registry.warm.lock().unwrap().len(), 0);
            assert_eq!(registry.idle.lock().unwrap().len(), 0);
            assert_eq!(shared.connections.load(Ordering::Relaxed), 0);
            assert_eq!(shared.admission.open(), 0);
        });
    }
}
