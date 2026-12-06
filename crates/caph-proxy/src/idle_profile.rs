//! Experiment-only park/wake tracing for the idle registry (feature
//! `idle-profile`); absent from normal builds.
use std::{
    collections::BTreeMap,
    future::Future,
    io::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};
const LIMIT: u64 = 4096;
#[derive(Clone, Copy)]
pub(super) struct Trace {
    id: u64,
    peer: SocketAddr,
    park: u64,
    wake: u64,
    kind: &'static str,
}
#[derive(Default)]
struct State {
    parks: u64,
    wakes: u64,
    data_wakes: u64,
    eof_wakes: u64,
    error_wakes: u64,
    spawns: u64,
    starts: u64,
    discarded: u64,
    active: BTreeMap<u32, Trace>,
    rows: Vec<String>,
}
pub(super) struct Profile {
    epoch: Instant,
    state: Mutex<State>,
}
impl Profile {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            state: Mutex::new(State::default()),
        }
    }
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
    }
    pub(super) fn park(&self, index: u32, peer: SocketAddr) {
        let park = self.now();
        let mut s = self.state.lock().unwrap();
        s.parks += 1;
        if s.parks <= LIMIT {
            let id = s.parks;
            s.active.insert(
                index,
                Trace {
                    id,
                    peer,
                    park,
                    wake: 0,
                    kind: "unknown",
                },
            );
            s.rows.push(format!(
                "idle-latency event=park registry={:p} id={id} peer={peer} park_ns={park}",
                self
            ));
        }
    }
    pub(super) fn discard(&self, index: u32) {
        let mut s = self.state.lock().unwrap();
        s.discarded += 1;
        s.active.remove(&index);
    }
    pub(super) fn wake(&self, index: u32, kind: &'static str) -> Option<Trace> {
        // Observation after epoll_wait, not kernel readiness time.
        let wake = self.now();
        let mut s = self.state.lock().unwrap();
        s.wakes += 1;
        match kind {
            "data" => s.data_wakes += 1,
            "eof" => s.eof_wakes += 1,
            _ => s.error_wakes += 1,
        }
        s.active.remove(&index).map(|mut t| {
            t.wake = wake;
            t.kind = kind;
            t
        })
    }
    pub(super) fn wrap<F: Future>(
        self: &Arc<Self>,
        trace: Option<Trace>,
        future: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        let profile = Arc::clone(self);
        self.state.lock().unwrap().spawns += 1;
        let spawn = self.now();
        async move {
            // First poll of the spawned wrapper, before polling serve_plain.
            let start = profile.now();
            {
                let mut s = profile.state.lock().unwrap();
                s.starts += 1;
                if let Some(t) = trace {
                    s.rows.push(format!("idle-latency event=start registry={:p} id={} peer={} park_ns={} wake_ns={} spawn_ns={} start_ns={} kind={}",
                        Arc::as_ptr(&profile), t.id, t.peer, t.park, t.wake, spawn, start, t.kind));
                }
            }
            future.await
        }
    }
    pub(super) fn report(&self) {
        let now = self.now();
        let (rows, summary) = {
            let mut s = self.state.lock().unwrap();
            let summary = format!(
                "idle-latency event=counts registry={:p} at_ns={now} parks={} wakes={} spawns={} starts={} discarded={} sampled={} data_wakes={} eof_wakes={} error_wakes={} limit={LIMIT}",
                self,
                s.parks,
                s.wakes,
                s.spawns,
                s.starts,
                s.discarded,
                s.parks.min(LIMIT),
                s.data_wakes,
                s.eof_wakes,
                s.error_wakes
            );
            (std::mem::take(&mut s.rows), summary)
        };
        // No application logger lock, and never stdout while holding state.
        // At most 2*LIMIT detail rows per registry lifetime; one summary/2s.
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for row in rows {
            let _ = writeln!(out, "{row}");
        }
        let _ = writeln!(out, "{summary}");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_slots_caps_and_first_poll_timestamp() {
        let p = Arc::new(Profile::new());
        let peer = "127.0.0.1:12345".parse().unwrap();
        p.park(7, peer);
        let first = p.wake(7, "data").unwrap();
        p.park(7, peer);
        let second = p.wake(7, "data").unwrap();
        assert_ne!(first.id, second.id);
        let future = p.wrap(Some(first), std::future::ready(()));
        assert_eq!(p.state.lock().unwrap().starts, 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(future);
        let s = p.state.lock().unwrap();
        assert_eq!((s.parks, s.wakes, s.spawns, s.starts), (2, 2, 1, 1));
        let row = s.rows.last().unwrap();
        let field = |name: &str| {
            row.split_whitespace()
                .find_map(|x| x.strip_prefix(name))
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        assert!(field("start_ns=") >= field("spawn_ns=") + 1_000_000);
        assert!(field("spawn_ns=") >= field("wake_ns="));
        assert!(field("wake_ns=") >= field("park_ns="));
        drop(s);
        for _ in 2..LIMIT + 3 {
            p.park(7, peer);
            p.discard(7);
        }
        let s = p.state.lock().unwrap();
        assert_eq!(s.parks, LIMIT + 3);
        assert!(s.active.is_empty());
        assert_eq!(s.rows.len(), LIMIT as usize + 1);
        assert_eq!(s.discarded, LIMIT + 1);
    }
}
