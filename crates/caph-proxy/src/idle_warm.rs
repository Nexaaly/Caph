//! Warm parking: a quiet plain socket expected back soon keeps its Tokio
//! registration and a small waker instead of moving into the registry epoll,
//! so waking it costs no epoll_ctl, getpeername or registry epoll_wait. Warm
//! sockets cool into the cold tier after [`WARM_FOR`], in park order, and park
//! warm only when their idle deadline is further away than that, so the cold
//! tier's deadline heap enforces every deadline. A wake is only a hint:
//! a socket resumes on real readiness (bytes, EOF or an error).

use super::{Park, Registry};
use crate::{
    admission::Admitted,
    server::{ConnGuard, Resumed},
};
use caph_http::buf::RecvBuf;
use std::{
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    sync::{Arc, Weak},
    task::{Context, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

/// How long a warm socket stays warm before it moves to the epoll registry.
/// A connection whose last pause was shorter (but too long to stay active, a
/// poller every few seconds) parks warm. A connection quiet this long is
/// idle, and idle sockets live in the registry, where they cost the least.
pub(crate) const WARM_FOR: Duration = Duration::from_secs(5);

/// A socket parked warm: no task, but still registered with Tokio.
struct Warm {
    stream: TcpStream,
    admitted: Admitted,
    conn: ConnGuard,
    peer: SocketAddr,
    port: u16,
    local_port: u16,
    deadline: Instant,
    cool_at: Instant,
    // Whether it also holds a disarmed registration in the registry epoll.
    cold: bool,
    generation: u32,
    waker: Waker,
}

#[derive(Default)]
pub(super) struct WarmSet {
    slots: Vec<Option<Warm>>,
    free: Vec<u32>,
    // Park order is cooling order (WARM_FOR is fixed); woken entries go stale
    // and are dropped when they reach the front, so the queue holds at most
    // the parks of the last WARM_FOR.
    order: VecDeque<(u32, u32)>,
    generation: u32,
}

impl WarmSet {
    fn insert(&mut self, warm: Warm) -> u32 {
        let index = match self.free.pop() {
            Some(index) => {
                self.slots[index as usize] = Some(warm);
                index
            }
            None => {
                self.slots.push(Some(warm));
                u32::try_from(self.slots.len() - 1).expect("warm slot index fits u32")
            }
        };
        let generation = self.slots[index as usize].as_ref().unwrap().generation;
        self.order.push_back((index, generation));
        index
    }

    /// The live entry at `index` if it is still the one that was parked.
    fn get(&self, index: u32, generation: u32) -> Option<&Warm> {
        self.slots
            .get(index as usize)?
            .as_ref()
            .filter(|warm| warm.generation == generation)
    }

    fn take(&mut self, index: u32, generation: u32) -> Option<Warm> {
        self.get(index, generation)?;
        self.free.push(index);
        self.slots[index as usize].take()
    }

    /// When the oldest live warm socket cools, dropping stale order entries.
    pub(super) fn next_cooling(&mut self) -> Option<Instant> {
        while let Some(&(index, generation)) = self.order.front() {
            match self.get(index, generation) {
                Some(warm) => return Some(warm.cool_at),
                None => {
                    self.order.pop_front();
                }
            }
        }
        None
    }

    pub(super) fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }
}

/// Wakes the registry for one warm socket; the generation makes a waker left
/// behind in Tokio after its socket moved on a harmless no-op.
struct WarmWaker {
    registry: Weak<Registry>,
    index: u32,
    generation: u32,
}

impl Wake for WarmWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .woken
                .lock()
                .unwrap()
                .push((self.index, self.generation));
            registry.warm_ready.notify_one();
        }
    }
}

/// Whether `stream` is readable now, registering `waker` for its readiness
/// otherwise. Outside the current task's cooperative budget: an exhausted
/// budget would answer Pending and wake `waker` at once, a wake with nothing
/// to read.
fn readable_now(stream: &TcpStream, waker: &Waker) -> bool {
    let poll = std::future::poll_fn(|cx| stream.poll_read_ready(cx));
    let poll = std::pin::pin!(tokio::task::coop::unconstrained(poll));
    poll.poll(&mut Context::from_waker(waker)).is_ready()
}

impl Registry {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn park_warm(
        self: &Arc<Self>,
        stream: TcpStream,
        admitted: Admitted,
        conn: ConnGuard,
        peer: SocketAddr,
        port: u16,
        local_port: u16,
        park: Park,
    ) {
        let mut warm = self.warm.lock().unwrap();
        // Re-check under the lock so a concurrent shutdown drain on a
        // multi-threaded runtime cannot exit before this entry is inserted.
        if self.shared.is_shutting_down() {
            return;
        }
        let first = warm.next_cooling().is_none();
        let generation = warm.generation;
        warm.generation = generation.wrapping_add(1);
        let index = warm.insert(Warm {
            stream,
            admitted,
            conn,
            peer,
            port,
            local_port,
            deadline: park.deadline,
            cool_at: Instant::now() + WARM_FOR,
            cold: park.cold,
            generation,
            waker: Waker::noop().clone(),
        });
        let entry = warm.slots[index as usize].as_mut().expect("just inserted");
        entry.waker = Waker::from(Arc::new(WarmWaker {
            registry: Arc::downgrade(self),
            index,
            generation,
        }));
        // Bytes that came after the quiet check are ready now: the socket
        // resumes on the poller's next pass.
        let ready = readable_now(&entry.stream, &entry.waker);
        drop(warm);
        if ready {
            self.woken.lock().unwrap().push((index, generation));
            self.warm_ready.notify_one();
        } else if first {
            // The poller's sleep now also ends when this socket cools.
            self.earlier.notify_one();
        }
    }

    pub(super) fn close_all_warm(&self) {
        // Dropping every `Warm` releases both its `Admitted` and `ConnGuard`.
        drop(std::mem::take(&mut *self.warm.lock().unwrap()));
    }

    /// Resumes warm sockets their wakers reported and moves the ones quiet
    /// for [`WARM_FOR`] into the epoll registry.
    pub(super) fn tend_warm(&self) {
        let woken = std::mem::take(&mut *self.woken.lock().unwrap());
        for (index, generation) in woken {
            let mut warm = self.warm.lock().unwrap();
            // A spurious wake leaves the socket parked, its waker registered.
            let ready = warm
                .get(index, generation)
                .is_some_and(|entry| readable_now(&entry.stream, &entry.waker));
            let entry = match ready {
                true => warm.take(index, generation).expect("just seen live"),
                false => continue,
            };
            drop(warm);
            if self.shared.is_shutting_down() || entry.deadline <= Instant::now() {
                drop(entry);
                continue;
            }
            let resumed = Resumed {
                parked_until: entry.deadline,
                cold: entry.cold,
                buf: RecvBuf::default(),
            };
            self.spawn(
                entry.stream,
                entry.peer,
                entry.port,
                entry.local_port,
                entry.admitted,
                entry.conn,
                resumed,
            );
        }
        let now = Instant::now();
        loop {
            let mut warm = self.warm.lock().unwrap();
            match warm.next_cooling() {
                Some(at) if at <= now => {}
                _ => break,
            }
            let (index, generation) = warm.order.pop_front().expect("next_cooling saw it");
            let entry = warm
                .take(index, generation)
                .expect("next_cooling saw it live");
            drop(warm);
            let park = Park {
                deadline: entry.deadline,
                cold: entry.cold,
                warm: false,
            };
            if let Ok(stream) = entry.stream.into_std() {
                self.park_cold(
                    stream,
                    entry.admitted,
                    entry.conn,
                    entry.peer,
                    entry.port,
                    entry.local_port,
                    park,
                );
            }
        }
    }
}
