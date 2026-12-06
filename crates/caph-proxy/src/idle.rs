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
    runtime::Shared,
    supervise::{LOOP_BUDGET, TICK, supervise},
};
use caph_http::buf::RecvBuf;
use caph_sys::{Epoll, EpollEvent};
use std::{
    cell::RefCell,
    io,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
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

struct Registry {
    epoll: AsyncFd<Epoll>,
    shared: Arc<Shared>,
    epoch: Instant,
    idle: Mutex<Store>,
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

pub(crate) fn park(
    stream: TcpStream,
    shared: Arc<Shared>,
    peer: SocketAddr,
    port: u16,
    admitted: Admitted,
    park: Park,
) {
    // A shutdown may start during the quiet window or before this poller exists.
    if shared.is_shutting_down() {
        shared.connections.fetch_sub(1, Ordering::Relaxed);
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
                        shared.connections.fetch_sub(1, Ordering::Relaxed);
                        return;
                    }
                };
                let registry = Arc::new(Registry {
                    epoll,
                    shared: Arc::clone(&shared),
                    epoch: Instant::now(),
                    idle: Mutex::new(Store::default()),
                    warm: Mutex::new(WarmSet::default()),
                    woken: Mutex::new(Vec::new()),
                    warm_ready: tokio::sync::Notify::new(),
                    earlier: tokio::sync::Notify::new(),
                    #[cfg(feature = "idle-profile")]
                    profile: Arc::new(profile::Profile::new()),
                });
                let for_task = Arc::clone(&registry);
                supervise("plain idle sockets", LOOP_BUDGET, move |beat| {
                    let registry = Arc::clone(&for_task);
                    async move { registry.run(beat).await }
                });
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
            registry.park_warm(stream, admitted, peer, port, park);
            return;
        }
        match stream.into_std() {
            Ok(stream) => registry.park_cold(stream, admitted, peer, port, park),
            Err(_) => {
                shared.connections.fetch_sub(1, Ordering::Relaxed);
            }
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
            counts.1 += registry.idle.lock().unwrap().slots.iter().flatten().count();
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

    fn close(&self, entry: Idle) {
        // Closing the socket removes its registration.
        drop(entry);
        self.shared.connections.fetch_sub(1, Ordering::Relaxed);
    }

    fn park_cold(
        &self,
        stream: std::net::TcpStream,
        admitted: Admitted,
        _peer: SocketAddr,
        port: u16,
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
            drop(idle.remove(index));
            self.shared.connections.fetch_sub(1, Ordering::Relaxed);
        } else if idle.first().is_some_and(|(first, _)| first == index) {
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
                idle.slots.iter().filter(|s| s.is_some()).count(),
                idle.slots.capacity(),
            )
        };
        println!(
            "idle-registry slots={slots} capacity={capacity} record={} slot={}",
            std::mem::size_of::<Idle>(),
            std::mem::size_of::<Option<Idle>>()
        );
    }

    /// Starts an active task for a resumed socket.
    fn spawn(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        port: u16,
        admitted: Admitted,
        resumed: crate::server::Resumed,
    ) {
        let shared = Arc::clone(&self.shared);
        // A connection future is kilobytes: spawning it moves it into the
        // task and finishing overwrites it again, per wake. Spawn only its
        // arguments and box it once there.
        tokio::spawn(async move {
            let serve =
                crate::server::serve_plain(shared, stream, peer, port, admitted, Some(resumed));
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
                    self.close(idle.remove(index).unwrap());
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
                .map(|(_, at)| self.epoch + Duration::from_millis(at));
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
                            break;
                        }
                    };
                    if count == 0 {
                        break;
                    }
                    let drained = count < events.len();
                    for event in &events[..count] {
                        if let Some(entry) = idle.remove(event.token() as u32) {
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
                            ready.push((entry, trace));
                            #[cfg(not(feature = "idle-profile"))]
                            ready.push(entry);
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
                    self.close(idle.remove(index).unwrap());
                }
            }
            if let Some(interest) = interest.as_mut() {
                interest.clear_ready();
            }
            for entry in ready.drain(..) {
                #[cfg(feature = "idle-profile")]
                let (entry, trace) = entry;
                if self.shared.is_shutting_down() || entry.deadline <= self.now() {
                    self.close(entry);
                    continue;
                }
                // Epoll reported the socket readable: read the request now, so
                // its task parses at once instead of waiting a runtime turn for
                // readiness of the new registration. A closed peer ends here.
                let mut buf = RecvBuf::default();
                match buf.read_with(|data| caph_sys::recv_spare(entry.stream.as_raw_fd(), data)) {
                    Ok(0) => {
                        self.close(entry);
                        continue;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        self.close(entry);
                        continue;
                    }
                }
                // Peer data is kernel-owned while parked, not 32 bytes per record.
                let peer = match entry.stream.peer_addr() {
                    Ok(peer) => peer,
                    Err(_) => {
                        self.close(entry);
                        continue;
                    }
                };
                match TcpStream::from_std(entry.stream) {
                    Ok(stream) => {
                        let resumed = crate::server::Resumed {
                            parked_until: self.epoch + Duration::from_millis(entry.deadline),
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
                                    admitted,
                                    Some(resumed),
                                );
                                Box::pin(serve).await
                            }));
                        }
                        #[cfg(not(feature = "idle-profile"))]
                        self.spawn(stream, peer, entry.port, entry.admitted, resumed);
                    }
                    Err(e) => {
                        caph_obs::warn!("idle socket re-registration failed: {e}");
                        self.shared.connections.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}
