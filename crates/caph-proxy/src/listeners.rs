//! The listening sockets: one set per configured port (plus the QUIC
//! endpoint on TLS ports), reconciled on reload. Each accept loop runs under
//! [`supervise`](crate::supervise), so a panicking loop is restarted on the
//! same bound socket instead of leaving its port unanswered.
//!
//! With [`Workers`], a port has one `SO_REUSEPORT` socket and accept loop
//! per worker, each registered on that worker's runtime; without, one socket
//! and loop on the current runtime (tests, `caph proxy`).

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpListener, TcpSocket},
    sync::{oneshot, watch},
};

use crate::{
    runtime::Shared,
    server::accept_on_with_tls_admission,
    supervise::{LOOP_BUDGET, Supervised, supervise_stoppable},
    tls_admission::TlsAdmission,
    workers::{WorkerCmd, WorkerListenerSpec, Workers},
};

/// Monotonic identifier for worker-root TCP listener registrations so multiple
/// `Listeners` instances sharing one `Arc<Workers>` never collide.
static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);
/// Shared bound when waiting on workers to acknowledge listener add or remove
/// commands so a stalled synchronous module cannot freeze config reload or
/// shutdown and upgrade control loops.
const WORKER_CMD_TIMEOUT: Duration = Duration::from_secs(2);

/// Binds `[::]:port` accepting both IPv4 and IPv6.
pub fn bind(port: u16) -> io::Result<TcpListener> {
    bind_with(port, false)
}

fn bind_with(port: u16, reuse_port: bool) -> io::Result<TcpListener> {
    let socket = dual_stack(port, reuse_port)?;
    socket.listen(4096)
}

fn dual_stack(port: u16, reuse_port: bool) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v6()?;
    caph_sys::set_ipv6_only(socket.as_raw_fd(), false)?;
    socket.set_reuseaddr(true)?;
    if reuse_port {
        socket.set_reuseport(true)?;
    }
    socket.set_nodelay(true)?;
    // RFC 5482: inherit TCP_USER_TIMEOUT onto accepted sockets before userspace
    // wakes so zero-window Sockstress peers cannot leave ~15 minute kernel orphans.
    caph_sys::set_tcp_user_timeout(socket.as_raw_fd(), caph_sys::DEFAULT_TCP_USER_TIMEOUT)?;
    // Cap unsent kernel write-queue bytes per accepted socket so slow readers
    // hit backpressure promptly instead of inflating sk_wmem across thousands of sockets.
    caph_sys::set_tcp_notsent_lowat(socket.as_raw_fd(), caph_sys::DEFAULT_TCP_NOTSENT_LOWAT)?;
    socket.bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))?;
    Ok(socket)
}

/// One `SO_REUSEPORT` listener per worker, each registered on its worker's
/// runtime. A preliminary plain non-`SO_REUSEPORT` bind runs first as
/// best-effort conflict detection against another process already listening on
/// `port` (not an atomic kernel lock across concurrent same-UID binders).
fn bind_workers(port: u16, workers: &Workers) -> io::Result<Vec<Arc<TcpListener>>> {
    drop(dual_stack(port, false)?);
    workers
        .handles()
        .map(|handle| {
            let _runtime = handle.enter();
            bind_with(port, true).map(Arc::new)
        })
        .collect()
}

/// UDP receive and send buffer we ask for per QUIC socket (the kernel may cap it).
const QUIC_SOCKET_BUFFER: i32 = caph_sys::DEFAULT_UDP_BUF_SIZE;

/// One `SO_REUSEPORT` UDP socket per worker, each registered on its worker's
/// runtime. Mirrors [`bind_workers`]: a preliminary plain non-`SO_REUSEPORT`
/// probe bind runs first as best-effort conflict detection so another process
/// already holding `port` fails fast with `EADDRINUSE` (the drop-then-rebind
/// probe is best-effort, not an atomic kernel reservation across concurrent
/// same-UID binders).
fn bind_quic_workers(port: u16, workers: &Workers) -> io::Result<Vec<Arc<tokio::net::UdpSocket>>> {
    drop(caph_sys::bind_udp_dual_stack_reuseport(
        port,
        QUIC_SOCKET_BUFFER,
        QUIC_SOCKET_BUFFER,
        false,
    )?);
    workers
        .handles()
        .map(|handle| {
            let _runtime = handle.enter();
            let socket = caph_sys::bind_udp_dual_stack_reuseport(
                port,
                QUIC_SOCKET_BUFFER,
                QUIC_SOCKET_BUFFER,
                true,
            )?;
            tokio::net::UdpSocket::from_std(socket).map(Arc::new)
        })
        .collect()
}

/// Active TCP accept loop ownership for one listening port.
enum ActiveTcp {
    /// Non-worker mode (`Listeners::default()`, tests): supervised tasks on the
    /// caller's runtime.
    Supervised(Vec<Supervised>),
    /// Worker mode (`Listeners::with_workers`): listeners polled directly from
    /// each worker runtime's `block_on` root future, identified by
    /// `(worker_index, listener_id)`.
    Workers(Vec<(usize, u64)>),
}

/// One running port: its bound TCP sockets, the mode it serves, its stop
/// switch, TCP accept loops, and for TLS ports the per-worker QUIC UDP sockets
/// and reactors on the same port.
struct Active {
    tls: bool,
    /// `(worker_index, listener)` pairs (`worker_index == 0` without workers).
    /// Keeping the explicit worker index ensures dropping a dead worker's
    /// socket never shifts sibling sockets onto the wrong worker on mode
    /// switch or handover export.
    listeners: Vec<(usize, Arc<TcpListener>)>,
    stop: watch::Sender<bool>,
    tcp: ActiveTcp,
    quic: Vec<Supervised>,
    udp: Vec<Arc<tokio::net::UdpSocket>>,
    /// True when serving a legacy Handover V1 single non-`SO_REUSEPORT` UDP
    /// descriptor in worker-0 compatibility mode.
    udp_legacy: bool,
    quic_handover: watch::Sender<bool>,
}

/// Socket kind exported by [`Listeners::socket_fds`] for exec handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExportedKind {
    Tcp(usize),
    Udp(usize),
    /// Legacy Handover V1 single non-`SO_REUSEPORT` UDP socket.
    UdpLegacy,
}

/// One listening descriptor exported by [`Listeners::socket_fds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExportedSocket {
    pub port: u16,
    pub kind: ExportedKind,
    pub fd: RawFd,
}

/// Descriptors received from the previous process. Each TCP port has one
/// socket per worker; UDP has either one `SO_REUSEPORT` socket per worker
/// (Handover V2, `Some(index)`) or one legacy single socket (Handover V1,
/// `None`).
pub struct InheritedSockets {
    pub tcp: Vec<(u16, usize, OwnedFd)>,
    pub udp: Vec<(u16, Option<usize>, OwnedFd)>,
    pub workers: usize,
}

/// Inherited UDP sockets already validated and converted onto their worker
/// runtimes.
enum InheritedUdp {
    /// Handover V2: one `SO_REUSEPORT` UDP socket per worker (`0..workers`).
    Workers(Vec<Arc<tokio::net::UdpSocket>>),
    /// Legacy Handover V1: single non-`SO_REUSEPORT` UDP socket on worker 0.
    Legacy(Arc<tokio::net::UdpSocket>),
}

/// Validates the old port set and classifies the new Caphfile's ports before
/// any inherited socket is registered. A changed Caphfile may add or drop
/// ports; every inherited TCP port needs at least one valid unique worker
/// socket in `0..workers` (missing worker slots are rebound with
/// `SO_REUSEPORT` on retained ports during [`Listeners::reconcile_inherited`]),
/// and every inherited UDP port needs either one legacy V1 socket (`None`) or
/// a complete V2 worker set (`0..workers`).
fn match_ports(
    workers: usize,
    tcp: &[(u16, usize)],
    udp: &[(u16, Option<usize>)],
    wanted: &[u16],
) -> io::Result<(Vec<u16>, Vec<u16>, Vec<u16>)> {
    if workers == 0 {
        return Err(io::Error::other("no inherited workers"));
    }
    let mut slots = HashSet::new();
    let mut old = HashSet::new();
    for &(port, index) in tcp {
        if index >= workers || !slots.insert((port, index)) {
            return Err(io::Error::other(
                "invalid or duplicate inherited TCP worker",
            ));
        }
        old.insert(port);
    }
    let mut udp_legacy = HashSet::new();
    let mut udp_worker_ports = HashSet::new();
    let mut udp_slots = HashSet::new();
    for &(port, worker) in udp {
        if !old.contains(&port) {
            return Err(io::Error::other("invalid inherited UDP port"));
        }
        match worker {
            None => {
                if udp_worker_ports.contains(&port) || !udp_legacy.insert(port) {
                    return Err(io::Error::other("duplicate or mixed inherited UDP port"));
                }
            }
            Some(index) => {
                if udp_legacy.contains(&port)
                    || index >= workers
                    || !udp_slots.insert((port, index))
                {
                    return Err(io::Error::other(
                        "invalid or duplicate inherited UDP worker",
                    ));
                }
                udp_worker_ports.insert(port);
            }
        }
    }
    if udp_worker_ports
        .iter()
        .any(|port| (0..workers).any(|index| !udp_slots.contains(&(*port, index))))
    {
        return Err(io::Error::other("incomplete inherited UDP worker set"));
    }
    let wanted: HashSet<u16> = wanted.iter().copied().collect();
    let mut retained: Vec<_> = wanted.intersection(&old).copied().collect();
    let mut added: Vec<_> = wanted.difference(&old).copied().collect();
    let mut dropped: Vec<_> = old.difference(&wanted).copied().collect();
    retained.sort_unstable();
    added.sort_unstable();
    dropped.sort_unstable();
    Ok((retained, added, dropped))
}

/// Sockets a new config needs, bound before it goes live.
pub struct Prepared {
    wanted: Vec<(u16, bool)>,
    bound: HashMap<u16, Vec<Arc<TcpListener>>>,
}

/// QUIC reactors from a removed TLS port that are still draining existing
/// connections. Does not retain strong `Arc<UdpSocket>` handles so the kernel
/// frees the port the instant the last draining connection closes; if a reload
/// re-adds the same TLS port before drain completes, we cancel these tasks via
/// `handover` and await their socket drop before rebinding.
struct DrainingQuic {
    handover: watch::Sender<bool>,
    tasks: Vec<Supervised>,
}

/// The running accept loops, per port.
#[derive(Default)]
pub struct Listeners {
    active: HashMap<u16, Active>,
    draining_udp: HashMap<u16, DrainingQuic>,
    workers: Option<Arc<Workers>>,
    /// Shared across all fallback `accept_on` TLS listeners on this runtime
    /// when running without [`Workers`]. Unused in worker mode (where each
    /// worker thread owns its own `Arc<TlsAdmission>`).
    fallback_tls_admission: Option<Arc<TlsAdmission>>,
    quic_gate: Option<watch::Receiver<bool>>,
}

impl Listeners {
    /// Listeners whose accept loops run on `workers`, one per worker.
    pub fn with_workers(workers: Arc<Workers>) -> Listeners {
        Listeners {
            active: HashMap::new(),
            draining_udp: HashMap::new(),
            workers: Some(workers),
            fallback_tls_admission: None,
            quic_gate: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_fallback_tls_admission(tls_admission: Arc<TlsAdmission>) -> Listeners {
        Listeners {
            active: HashMap::new(),
            draining_udp: HashMap::new(),
            workers: None,
            fallback_tls_admission: Some(tls_admission),
            quic_gate: None,
        }
    }

    /// Delay inherited UDP reads until the parent has stopped its endpoint.
    pub fn gate_quic(&mut self, gate: watch::Receiver<bool>) {
        self.quic_gate = Some(gate);
    }

    fn bind_port(&self, port: u16) -> io::Result<Vec<Arc<TcpListener>>> {
        match &self.workers {
            Some(workers) => bind_workers(port, workers),
            None => Ok(vec![Arc::new(bind(port)?)]),
        }
    }

    /// Binds every port `config` needs that is not open yet. On failure
    /// nothing has changed: the sockets bound so far close again. A port
    /// switching between plain HTTP and TLS keeps its socket, so the switch
    /// never races the old loop for the address.
    pub fn prepare(&self, config: &caph_config::Config) -> io::Result<Prepared> {
        let wanted: Vec<(u16, bool)> = config.listeners.iter().map(|l| (l.port, l.tls)).collect();
        let mut bound = HashMap::new();
        for &(port, _) in &wanted {
            if !self.active.contains_key(&port) {
                let listeners = self.bind_port(port).map_err(|e| {
                    io::Error::new(e.kind(), format!("port {port}: {}", bind_hint(&e)))
                })?;
                bound.insert(port, listeners);
            }
        }
        Ok(Prepared { wanted, bound })
    }

    /// Makes the running ports match the prepared config, which must already
    /// be live in `shared`: stops removed ports (their open connections finish
    /// normally), restarts ports whose mode changed on the same socket, and
    /// starts new ones.
    pub async fn apply(&mut self, shared: &Arc<Shared>, mut prepared: Prepared) {
        self.draining_udp
            .retain(|_, draining| !draining.tasks.iter().all(Supervised::is_finished));
        let removed: Vec<u16> = self
            .active
            .keys()
            .filter(|port| !prepared.wanted.iter().any(|(p, _)| p == *port))
            .copied()
            .collect();
        for port in removed {
            if let Some(active) = self.active.remove(&port) {
                active.stop.send_replace(true);
                if !active.quic.is_empty() {
                    shared.set_alt_svc(port, None);
                    if let Some(prev) = self.draining_udp.insert(
                        port,
                        DrainingQuic {
                            handover: active.quic_handover,
                            tasks: active.quic,
                        },
                    ) {
                        prev.handover.send_replace(true);
                    }
                }
                // Drop `active.listeners` and wait for accept loops to exit
                // (they do not drain connections; they stop immediately on
                // `stop`) so a rapid remove-and-readd reload never races its
                // own TCP probe bind for `EADDRINUSE`.
                drop(active.listeners);
                let deadline = Instant::now() + WORKER_CMD_TIMEOUT;
                stop_tcp(self.workers.as_deref(), active.tcp, deadline).await;
            }
        }
        for (port, tls) in prepared.wanted.clone() {
            let listeners = match self.active.remove(&port) {
                Some(mut active) if active.tls == tls => {
                    if tls && active.quic.is_empty() {
                        // Do not treat matching TLS mode alone as proof HTTP/3
                        // is provisioned: stop any draining group on this port
                        // and retry UDP/QUIC startup cleanly.
                        self.stop_draining_udp(port).await;
                        let stopped = active.stop.subscribe();
                        let handover = active.quic_handover.subscribe();
                        let (quic, udp, udp_legacy) =
                            self.provision_quic(shared, port, &stopped, &handover, None);
                        active.quic = quic;
                        active.udp = udp;
                        active.udp_legacy = udp_legacy;
                    }
                    self.active.insert(port, active);
                    continue;
                }
                Some(mut active) => {
                    // Mode switch: stop the old loops and let them return before
                    // the new ones accept on the same socket, so no connection
                    // is served in the old mode and UDP is free before any TLS
                    // return.
                    active.stop.send_replace(true);
                    let deadline = Instant::now() + WORKER_CMD_TIMEOUT;
                    if !active.quic.is_empty() {
                        shared.set_alt_svc(port, None);
                        for quic in active.quic {
                            await_stop(quic, deadline).await;
                        }
                    }
                    active.udp.clear();
                    stop_tcp(self.workers.as_deref(), active.tcp, deadline).await;
                    active.listeners
                }
                None => prepared
                    .bound
                    .remove(&port)
                    .expect("prepared binds new ports")
                    .into_iter()
                    .enumerate()
                    .collect(),
            };
            if tls {
                self.stop_draining_udp(port).await;
            }
            self.start(shared, port, tls, listeners, None).await;
        }
    }

    async fn stop_draining_udp(&mut self, port: u16) {
        if let Some(draining) = self.draining_udp.remove(&port) {
            draining.handover.send_replace(true);
            let deadline = Instant::now() + Duration::from_secs(2);
            for quic in draining.tasks {
                await_stop(quic, deadline).await;
            }
        }
    }

    /// Binds and starts what the config in `shared` needs (startup).
    pub async fn reconcile(&mut self, shared: &Arc<Shared>) -> io::Result<()> {
        let prepared = self.prepare(&shared.current().config)?;
        self.apply(shared, prepared).await;
        Ok(())
    }

    /// Starts on inherited sockets. Added ports are bound normally; dropped
    /// ports close as `inherited` is consumed. The whole descriptor set is
    /// validated before any inherited accept loop starts.
    pub async fn reconcile_inherited(
        &mut self,
        shared: &Arc<Shared>,
        inherited: InheritedSockets,
    ) -> io::Result<()> {
        let workers = Arc::clone(
            self.workers
                .as_ref()
                .ok_or_else(|| io::Error::other("workers required"))?,
        );
        if inherited.workers != workers.len() || inherited.workers == 0 {
            return Err(io::Error::other("inherited worker count differs"));
        }
        let current = shared.current();
        match_ports(
            inherited.workers,
            &inherited
                .tcp
                .iter()
                .map(|(p, i, _)| (*p, *i))
                .collect::<Vec<_>>(),
            &inherited
                .udp
                .iter()
                .map(|(p, i, _)| (*p, *i))
                .collect::<Vec<_>>(),
            &current
                .config
                .listeners
                .iter()
                .map(|l| l.port)
                .collect::<Vec<_>>(),
        )?;
        let mut tcp: HashMap<u16, Vec<Option<OwnedFd>>> = HashMap::new();
        for (port, index, fd) in inherited.tcp {
            if index >= inherited.workers {
                return Err(io::Error::other("inherited worker index out of range"));
            }
            let socket = std::net::TcpListener::from(fd);
            let addr = socket.local_addr()?;
            if addr.port() != port || !addr.is_ipv6() || !addr.ip().is_unspecified() {
                return Err(io::Error::other("inherited TCP port mismatch"));
            }
            let fd = OwnedFd::from(socket);
            let slots = tcp
                .entry(port)
                .or_insert_with(|| (0..inherited.workers).map(|_| None).collect());
            if slots[index].replace(fd).is_some() {
                return Err(io::Error::other("duplicate inherited TCP socket"));
            }
        }
        let mut udp_workers: HashMap<u16, Vec<Option<std::net::UdpSocket>>> = HashMap::new();
        let mut udp_legacy: HashMap<u16, std::net::UdpSocket> = HashMap::new();
        for (port, worker, fd) in inherited.udp {
            let socket = std::net::UdpSocket::from(fd);
            let addr = socket.local_addr()?;
            if addr.port() != port || !addr.is_ipv6() || !addr.ip().is_unspecified() {
                return Err(io::Error::other("inherited UDP port mismatch"));
            }
            match worker {
                None => {
                    if udp_workers.contains_key(&port) || udp_legacy.insert(port, socket).is_some()
                    {
                        return Err(io::Error::other("duplicate or mixed inherited UDP socket"));
                    }
                }
                Some(index) => {
                    if index >= inherited.workers || udp_legacy.contains_key(&port) {
                        return Err(io::Error::other("invalid inherited UDP worker"));
                    }
                    let slots = udp_workers
                        .entry(port)
                        .or_insert_with(|| (0..inherited.workers).map(|_| None).collect());
                    if slots[index].replace(socket).is_some() {
                        return Err(io::Error::other("duplicate inherited UDP socket"));
                    }
                }
            }
        }
        for slots in udp_workers.values() {
            if slots.iter().any(Option::is_none) {
                return Err(io::Error::other("incomplete inherited UDP worker set"));
            }
        }
        if udp_workers
            .keys()
            .chain(udp_legacy.keys())
            .any(|port| !tcp.contains_key(port))
        {
            return Err(io::Error::other("inherited UDP has no TCP port"));
        }
        let config = &current.config;
        let mut bound = HashMap::new();
        for listener in &config.listeners {
            if !tcp.contains_key(&listener.port) {
                bound.insert(listener.port, self.bind_port(listener.port)?);
            }
        }
        let mut prepared = Vec::with_capacity(config.listeners.len());
        for listener in &config.listeners {
            let port = listener.port;
            let sockets = if let Some(slots) = tcp.remove(&port) {
                let mut sockets = Vec::with_capacity(inherited.workers);
                for (index, fd) in slots.into_iter().enumerate() {
                    let _runtime = workers.handles().nth(index).expect("worker index").enter();
                    let socket = if let Some(fd) = fd {
                        let socket = std::net::TcpListener::from(fd);
                        let _ = caph_sys::set_tcp_nodelay(socket.as_raw_fd(), true);
                        let _ = caph_sys::set_tcp_user_timeout(
                            socket.as_raw_fd(),
                            caph_sys::DEFAULT_TCP_USER_TIMEOUT,
                        );
                        let _ = caph_sys::set_tcp_notsent_lowat(
                            socket.as_raw_fd(),
                            caph_sys::DEFAULT_TCP_NOTSENT_LOWAT,
                        );
                        socket.set_nonblocking(true)?;
                        TcpListener::from_std(socket)?
                    } else {
                        caph_obs::info!(
                            "rebinding missing inherited TCP worker {index} on port {port}"
                        );
                        bind_with(port, true).map_err(|e| {
                            io::Error::new(e.kind(), format!("port {port}: {}", bind_hint(&e)))
                        })?
                    };
                    sockets.push(Arc::new(socket));
                }
                sockets
            } else {
                bound.remove(&port).expect("new port bound")
            };
            let udp_sockets = if listener.tls {
                if let Some(slots) = udp_workers.remove(&port) {
                    let mut converted = Vec::with_capacity(inherited.workers);
                    for (index, socket) in slots.into_iter().enumerate() {
                        let _runtime = workers.handles().nth(index).expect("worker index").enter();
                        let socket = socket.expect("validated UDP socket set");
                        let is_v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
                        let _ = caph_sys::set_udp_pmtu_discover(socket.as_raw_fd(), is_v6);
                        socket.set_nonblocking(true)?;
                        converted.push(Arc::new(tokio::net::UdpSocket::from_std(socket)?));
                    }
                    Some(InheritedUdp::Workers(converted))
                } else if let Some(socket) = udp_legacy.remove(&port) {
                    let _runtime = workers.handles().next().expect("worker 0").enter();
                    // RFC 9000 section 14: ensure DF / PMTUDISC_DO is enabled on
                    // legacy Handover V1 sockets adopted from older binaries.
                    let is_v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
                    let _ = caph_sys::set_udp_pmtu_discover(socket.as_raw_fd(), is_v6);
                    socket.set_nonblocking(true)?;
                    Some(InheritedUdp::Legacy(Arc::new(
                        tokio::net::UdpSocket::from_std(socket)?,
                    )))
                } else {
                    None
                }
            } else {
                None
            };
            prepared.push((port, listener.tls, sockets, udp_sockets));
        }
        // No conversion or new-port bind remains that could fail after an
        // inherited accept loop begins serving requests.
        for (port, tls, sockets, udp_sockets) in prepared {
            self.start(
                shared,
                port,
                tls,
                sockets.into_iter().enumerate().collect(),
                udp_sockets,
            )
            .await;
        }
        Ok(())
    }

    /// The stable descriptors to pass through exec. Only the child clears
    /// FD_CLOEXEC; the parent retains ownership until handover.
    pub fn socket_fds(&self) -> Vec<ExportedSocket> {
        let mut fds = Vec::new();
        for (&port, active) in &self.active {
            for &(index, ref listener) in &active.listeners {
                fds.push(ExportedSocket {
                    port,
                    kind: ExportedKind::Tcp(index),
                    fd: listener.as_raw_fd(),
                });
            }
            if active.udp_legacy {
                if let Some(udp) = active.udp.first() {
                    fds.push(ExportedSocket {
                        port,
                        kind: ExportedKind::UdpLegacy,
                        fd: udp.as_raw_fd(),
                    });
                }
            } else {
                for (index, udp) in active.udp.iter().enumerate() {
                    fds.push(ExportedSocket {
                        port,
                        kind: ExportedKind::Udp(index),
                        fd: udp.as_raw_fd(),
                    });
                }
            }
        }
        fds.sort_unstable();
        fds
    }

    /// Stop accepting and wait until TCP acceptors and supervised QUIC
    /// receiver tasks exit. QUIC connection state cannot move to the new
    /// process, so the endpoint receivers return immediately instead of
    /// draining them.
    pub async fn stop_for_handover(&mut self) {
        let active = std::mem::take(&mut self.active);
        let draining = std::mem::take(&mut self.draining_udp);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut worker_acks = Vec::new();
        for port in active.values() {
            port.stop.send_replace(true);
            port.quic_handover.send_replace(true);
            if let ActiveTcp::Workers(entries) = &port.tcp
                && let Some(workers) = self.workers.as_deref()
            {
                for &(worker_idx, id) in entries {
                    let (tx, rx) = oneshot::channel();
                    if workers
                        .send_cmd(worker_idx, WorkerCmd::RemoveListener { id, done: Some(tx) })
                    {
                        worker_acks.push(rx);
                    }
                }
            }
        }
        for d in draining.values() {
            d.handover.send_replace(true);
        }
        for (_, d) in draining {
            for quic in d.tasks {
                await_stop(quic, deadline).await;
            }
        }
        for (_, port) in active {
            for quic in port.quic {
                await_stop(quic, deadline).await;
            }
            if let ActiveTcp::Supervised(tasks) = port.tcp {
                for tcp in tasks {
                    await_stop(tcp, deadline).await;
                }
            }
        }
        for ack in worker_acks {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(remaining, ack).await;
        }
    }

    /// Reloads to `config` atomically: binds what it needs first, then makes
    /// it live, then moves the listeners over. Any failure leaves the running
    /// config and ports as they were. Returns the new generation.
    pub async fn reload(
        &mut self,
        shared: &Arc<Shared>,
        config: caph_config::Config,
    ) -> Result<u64, String> {
        let prepared = self
            .prepare(&config)
            .map_err(|e| format!("cannot bind {e}"))?;
        // Loading certificate files and resolving upstream names block.
        let live = Arc::clone(shared);
        let generation = tokio::task::spawn_blocking(move || live.reload(config))
            .await
            .map_err(|e| e.to_string())??;
        self.apply(shared, prepared).await;
        Ok(generation)
    }

    fn provision_quic(
        &self,
        shared: &Arc<Shared>,
        port: u16,
        stopped: &watch::Receiver<bool>,
        quic_handover_rx: &watch::Receiver<bool>,
        inherited_udp: Option<InheritedUdp>,
    ) -> (Vec<Supervised>, Vec<Arc<tokio::net::UdpSocket>>, bool) {
        // RFC 9114 section 3.1: HTTP/3 on the same port over UDP, found by
        // clients through Alt-Svc. Without it TCP keeps serving.
        let bound_udp = match inherited_udp {
            Some(InheritedUdp::Workers(sockets)) => Ok((sockets, false)),
            Some(InheritedUdp::Legacy(socket)) => Ok((vec![socket], true)),
            None => match &self.workers {
                Some(workers) => bind_quic_workers(port, workers).map(|s| (s, false)),
                None => bind_quic(port).map(|s| (vec![s], false)),
            },
        };
        match bound_udp {
            Ok((sockets, legacy)) => {
                if legacy {
                    caph_obs::info!(
                        "listening on port {port} (QUIC, HTTP/3 legacy handover compatibility)"
                    );
                } else {
                    caph_obs::info!("listening on port {port} (QUIC, HTTP/3)");
                }
                shared.set_alt_svc(port, Some(crate::h3::alt_svc(port)));
                let (port_shared, forwarded_rxs) = crate::h3::PortGroup::create(sockets.len());
                let quic = sockets
                    .iter()
                    .zip(forwarded_rxs)
                    .enumerate()
                    .map(|(i, (socket, forwarded_rx))| {
                        let (shared, socket, stopped, handover) = (
                            Arc::clone(shared),
                            Arc::clone(socket),
                            stopped.clone(),
                            quic_handover_rx.clone(),
                        );
                        let port_shared = Arc::clone(&port_shared);
                        let rx_slot = Arc::new(std::sync::Mutex::new(Some(forwarded_rx)));
                        let gate = self.quic_gate.clone();
                        let name = match &self.workers {
                            Some(_) => format!("http3 :{port} w{i}"),
                            None => format!("http3 :{port}"),
                        };
                        let _runtime = self
                            .workers
                            .as_ref()
                            .and_then(|workers| workers.handles().nth(i))
                            .map(|handle| handle.enter());
                        supervise_stoppable(name, LOOP_BUDGET, move |beat| {
                            let mut gate = gate.clone();
                            let shared = Arc::clone(&shared);
                            let socket = Arc::clone(&socket);
                            let port_shared = Arc::clone(&port_shared);
                            let rx_slot = Arc::clone(&rx_slot);
                            let stopped = stopped.clone();
                            let handover = handover.clone();
                            async move {
                                if let Some(ref mut gate) = gate {
                                    loop {
                                        beat.beat();
                                        if *stopped.borrow() || *handover.borrow() {
                                            return;
                                        }
                                        if *gate.borrow_and_update() {
                                            break;
                                        }
                                        if gate.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                crate::h3::serve_worker(
                                    shared,
                                    socket,
                                    port,
                                    i,
                                    port_shared,
                                    rx_slot,
                                    stopped,
                                    Some(handover),
                                    beat,
                                    crate::h3::RetryPolicy::Auto,
                                )
                                .await
                            }
                        })
                    })
                    .collect();
                (quic, sockets, legacy)
            }
            Err(e) => {
                caph_obs::warn!("HTTP/3 disabled on port {port}: {e}");
                (Vec::new(), Vec::new(), false)
            }
        }
    }

    async fn start(
        &mut self,
        shared: &Arc<Shared>,
        port: u16,
        tls: bool,
        listeners: Vec<(usize, Arc<TcpListener>)>,
        inherited_udp: Option<InheritedUdp>,
    ) {
        self.start_with_timeout(
            shared,
            port,
            tls,
            listeners,
            inherited_udp,
            WORKER_CMD_TIMEOUT,
        )
        .await;
    }

    async fn start_with_timeout(
        &mut self,
        shared: &Arc<Shared>,
        port: u16,
        tls: bool,
        listeners: Vec<(usize, Arc<TcpListener>)>,
        inherited_udp: Option<InheritedUdp>,
        ready_timeout: Duration,
    ) {
        let (stop, stopped) = watch::channel(false);
        let (kept_listeners, tcp) = if let Some(workers) = self.workers.as_deref() {
            let mut pending = Vec::with_capacity(listeners.len());
            for (worker_idx, listener) in listeners {
                let id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
                let (ready_tx, ready_rx) = oneshot::channel();
                let spec = WorkerListenerSpec {
                    id,
                    shared: Arc::clone(shared),
                    listener: Arc::clone(&listener),
                    port,
                    tls,
                    stop: stopped.clone(),
                };
                if workers.send_cmd(
                    worker_idx,
                    WorkerCmd::AddListener {
                        spec,
                        ready: ready_tx,
                    },
                ) {
                    pending.push((worker_idx, id, listener, ready_rx));
                } else {
                    caph_obs::warn!(
                        "worker {worker_idx} unavailable while adding listener on port {port}; closing listener socket"
                    );
                }
            }
            let deadline = Instant::now() + ready_timeout;
            let mut entries = Vec::with_capacity(pending.len());
            let mut kept = Vec::with_capacity(pending.len());
            for (worker_idx, id, listener, mut ready_rx) in pending {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let ack = if remaining.is_zero() {
                    match ready_rx.try_recv() {
                        Ok(()) => Ok(Ok(())),
                        Err(oneshot::error::TryRecvError::Closed) => Ok(Err(())),
                        Err(oneshot::error::TryRecvError::Empty) => Err(()),
                    }
                } else {
                    match tokio::time::timeout(remaining, ready_rx).await {
                        Ok(Ok(())) => Ok(Ok(())),
                        Ok(Err(_)) => Ok(Err(())),
                        Err(_) => Err(()),
                    }
                };
                match ack {
                    Ok(Ok(())) => {
                        entries.push((worker_idx, id));
                        kept.push((worker_idx, listener));
                    }
                    Ok(Err(())) => {
                        caph_obs::warn!(
                            "worker {worker_idx} dropped listener ready channel on port {port}; closing listener socket"
                        );
                    }
                    Err(()) => {
                        caph_obs::warn!(
                            "timed out waiting for worker {worker_idx} to start listener on port {port}; continuing"
                        );
                        entries.push((worker_idx, id));
                        kept.push((worker_idx, listener));
                    }
                }
            }
            (kept, ActiveTcp::Workers(entries))
        } else {
            let tls_admission = tls.then(|| {
                Arc::clone(
                    self.fallback_tls_admission
                        .get_or_insert_with(|| Arc::new(TlsAdmission::new())),
                )
            });
            let tasks = listeners
                .iter()
                .map(|(_, listener)| {
                    let (shared, listener, stopped, tls_admission) = (
                        Arc::clone(shared),
                        Arc::clone(listener),
                        stopped.clone(),
                        tls_admission.clone(),
                    );
                    let name = format!("accept :{port}");
                    supervise_stoppable(name, LOOP_BUDGET, move |beat| {
                        accept_on_with_tls_admission(
                            Arc::clone(&shared),
                            Arc::clone(&listener),
                            port,
                            tls,
                            stopped.clone(),
                            beat,
                            tls_admission.clone(),
                        )
                    })
                })
                .collect();
            (listeners, ActiveTcp::Supervised(tasks))
        };
        if kept_listeners.is_empty() {
            stop.send_replace(true);
            if tls {
                shared.set_alt_svc(port, None);
            }
            caph_obs::warn!(
                "no TCP listeners started on port {port}; skipping QUIC and leaving port inactive for reload retry"
            );
            return;
        }
        caph_obs::info!(
            "listening on port {port}{}",
            if tls { " (TLS)" } else { "" }
        );
        let (quic_handover, quic_handover_rx) = watch::channel(false);
        let (quic, udp, udp_legacy) = if tls {
            self.provision_quic(shared, port, &stopped, &quic_handover_rx, inherited_udp)
        } else {
            (Vec::new(), Vec::new(), false)
        };
        self.active.insert(
            port,
            Active {
                tls,
                listeners: kept_listeners,
                stop,
                tcp,
                quic,
                udp,
                udp_legacy,
                quic_handover,
            },
        );
    }

    pub fn stop_all(&mut self) {
        for active in self.active.values() {
            active.stop.send_replace(true);
            if let ActiveTcp::Workers(entries) = &active.tcp
                && let Some(workers) = self.workers.as_deref()
            {
                for &(worker_idx, id) in entries {
                    let _ =
                        workers.send_cmd(worker_idx, WorkerCmd::RemoveListener { id, done: None });
                }
            }
        }
        for draining in self.draining_udp.values() {
            draining.handover.send_replace(true);
        }
        self.active.clear();
        self.draining_udp.clear();
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop_all();
    }
}

async fn stop_tcp(workers: Option<&Workers>, tcp: ActiveTcp, deadline: Instant) {
    match tcp {
        ActiveTcp::Supervised(tasks) => {
            for task in tasks {
                await_stop(task, deadline).await;
            }
        }
        ActiveTcp::Workers(entries) => {
            let Some(workers) = workers else {
                return;
            };
            let mut acks = Vec::with_capacity(entries.len());
            for (worker_idx, id) in entries {
                let (tx, rx) = oneshot::channel();
                if workers.send_cmd(worker_idx, WorkerCmd::RemoveListener { id, done: Some(tx) }) {
                    acks.push(rx);
                }
            }
            for ack in acks {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let _ = tokio::time::timeout(remaining, ack).await;
            }
        }
    }
}

async fn await_stop(task: Supervised, deadline: Instant) {
    // A supervisor may be sleeping in crash backoff or draining. Cancelling
    // through `Supervised` aborts AND awaits the inner task before returning,
    // guaranteeing bound sockets are released before mode switch or handover.
    task.await_or_cancel(deadline).await;
}

/// Operator-facing reason for a failed bind.
fn bind_hint(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => {
            format!("{e} (ports below 1024 need CAP_NET_BIND_SERVICE or root)")
        }
        io::ErrorKind::AddrInUse => format!("{e} (another process is listening there)"),
        _ => e.to_string(),
    }
}

/// Binds the UDP side of a TLS port for QUIC, dual stack like [`bind`].
fn bind_quic(port: u16) -> io::Result<Arc<tokio::net::UdpSocket>> {
    let socket = caph_sys::bind_udp_dual_stack_reuseport(
        port,
        QUIC_SOCKET_BUFFER,
        QUIC_SOCKET_BUFFER,
        false,
    )?;
    tokio::net::UdpSocket::from_std(socket).map(Arc::new)
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener as StdListener,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    use super::{Listeners, await_stop, bind, match_ports};
    use crate::{runtime::Shared, supervise::supervise_stoppable_with};

    #[test]
    fn inherited_ports_can_be_retained_added_or_dropped() {
        let old = [(80, 0), (80, 1), (443, 0), (443, 1)];
        assert_eq!(
            match_ports(2, &old, &[(443, Some(0)), (443, Some(1))], &[80, 8443]).unwrap(),
            (vec![80], vec![8443], vec![443])
        );
        // Legacy V1 single UDP fd on a multi-worker binary is also accepted.
        assert_eq!(
            match_ports(2, &old, &[(443, None)], &[80, 443]).unwrap(),
            (vec![80, 443], vec![], vec![])
        );
    }

    #[test]
    fn incomplete_or_ambiguous_inherited_port_is_refused() {
        // Any non empty subset of valid unique TCP worker indices is accepted
        // (missing worker slots are rebound with SO_REUSEPORT on handover).
        assert_eq!(
            match_ports(2, &[(80, 0)], &[], &[80]).unwrap(),
            (vec![80], vec![], vec![])
        );
        assert_eq!(
            match_ports(4, &[(80, 0), (80, 3)], &[], &[80]).unwrap(),
            (vec![80], vec![], vec![])
        );
        assert!(match_ports(0, &[(80, 0)], &[], &[80]).is_err());
        assert!(match_ports(2, &[(80, 2)], &[], &[80]).is_err());
        assert!(match_ports(2, &[(80, 0), (80, 0)], &[], &[80]).is_err());
        assert!(match_ports(1, &[(80, 0)], &[(443, None)], &[80]).is_err());
        assert!(match_ports(1, &[(80, 0)], &[(80, None), (80, None)], &[80]).is_err());
        // V2 incomplete UDP worker set, out-of-range worker, duplicate worker,
        // and mixing legacy V1 with V2 worker UDP on the same port must fail.
        assert!(match_ports(2, &[(443, 0), (443, 1)], &[(443, Some(0))], &[443]).is_err());
        assert!(
            match_ports(
                2,
                &[(443, 0), (443, 1)],
                &[(443, Some(0)), (443, Some(2))],
                &[443]
            )
            .is_err()
        );
        assert!(
            match_ports(
                2,
                &[(443, 0), (443, 1)],
                &[(443, Some(0)), (443, Some(0))],
                &[443]
            )
            .is_err()
        );
        assert!(
            match_ports(
                2,
                &[(443, 0), (443, 1)],
                &[(443, None), (443, Some(0))],
                &[443]
            )
            .is_err()
        );
    }

    #[test]
    fn dropping_listeners_stops_accept_loops_and_releases_port() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = StdListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let config = caph_config::load_str(
                "Caphfile",
                &format!("http://localhost:{port} {{\n  respond \"ok\"\n}}\n"),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(config).unwrap();
            let mut listeners = Listeners::default();
            listeners.reconcile(&shared).await.unwrap();
            // Dropping `listeners` without calling `stop_all()` must signal
            // the accept loops to exit and release the bound socket.
            drop(listeners);
            let mut freed = false;
            for _ in 0..50 {
                if bind(port).is_ok() {
                    freed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(freed, "dropping Listeners must release port {port}");
        });
    }

    #[test]
    fn await_stop_aborts_timed_out_supervisor_and_inner_task() {
        struct FlagOnDrop(Arc<AtomicBool>);
        impl Drop for FlagOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dropped = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&dropped);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
            const SLOW: &[Duration] = &[Duration::from_secs(60)];
            let handle = supervise_stoppable_with(
                "test await_stop",
                Duration::from_secs(60),
                SLOW,
                move |_| {
                    let flag = Arc::clone(&flag);
                    let started_tx = Arc::clone(&started_tx);
                    async move {
                        let _guard = FlagOnDrop(flag);
                        if let Some(tx) = started_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::future::pending::<()>().await;
                    }
                },
            );
            started_rx.await.unwrap();
            await_stop(handle, Instant::now() + Duration::from_millis(20)).await;
            assert!(
                dropped.load(Ordering::SeqCst),
                "timed-out await_stop must have finished dropping the inner task before returning"
            );
        });
    }

    #[test]
    fn start_cleans_up_dead_worker_listeners_and_bounds_stalled_worker_wait() {
        use tokio::{net::TcpListener, sync::mpsc};

        use super::{ActiveTcp, ExportedKind};
        use crate::workers::{WorkerCmd, Workers};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx0, mut rx0) = mpsc::unbounded_channel::<WorkerCmd>();
            let (tx1, rx1) = mpsc::unbounded_channel::<WorkerCmd>();
            let (tx2, mut rx2) = mpsc::unbounded_channel::<WorkerCmd>();
            let (tx3, mut rx3) = mpsc::unbounded_channel::<WorkerCmd>();
            // Worker 1 is already dead before `send_cmd`.
            drop(rx1);

            // Worker 0 acks ready and retains its spec; Worker 2 drops spec and
            // ready without acking (simulating crash during registration);
            // Worker 3 holds the command without acking (simulating a stalled
            // synchronous module).
            let w0 = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Some(cmd) = rx0.recv().await {
                    if let WorkerCmd::AddListener { spec, ready } = cmd {
                        held.push(spec);
                        let _ = ready.send(());
                    }
                }
            });
            let w2 = tokio::spawn(async move {
                if let Some(WorkerCmd::AddListener { spec, ready }) = rx2.recv().await {
                    drop(spec);
                    drop(ready);
                }
            });
            let w3 = tokio::spawn(async move {
                let mut held = Vec::new();
                if let Some(cmd) = rx3.recv().await {
                    held.push(cmd);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });

            let workers = Arc::new(Workers::with_test_cmd_channels(
                tokio::runtime::Handle::current(),
                vec![tx0, tx1, tx2, tx3],
            ));
            let config = caph_config::load_str(
                "Caphfile",
                "http://localhost:8080 {\n  respond \"ok\"\n}\n",
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(config).unwrap();

            let l0 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let l1 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let l2 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let l3 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());

            let mut listeners = Listeners::with_workers(workers);
            let t0 = Instant::now();
            listeners
                .start_with_timeout(
                    &shared,
                    8080,
                    false,
                    vec![
                        (0, Arc::clone(&l0)),
                        (1, Arc::clone(&l1)),
                        (2, Arc::clone(&l2)),
                        (3, Arc::clone(&l3)),
                    ],
                    None,
                    Duration::from_millis(80),
                )
                .await;
            let elapsed = t0.elapsed();
            assert!(
                elapsed >= Duration::from_millis(70) && elapsed < Duration::from_secs(1),
                "expected bounded ~80ms start timeout, got {elapsed:?}"
            );

            // Dead worker 1 (send_cmd failed) and crashed worker 2 (ready dropped)
            // must not retain `TcpListener` clones in `Active.listeners`.
            assert_eq!(
                Arc::strong_count(&l1),
                1,
                "failed send_cmd must release dead worker listener immediately"
            );
            assert_eq!(
                Arc::strong_count(&l2),
                1,
                "dropped ready ack must release dead worker listener immediately"
            );
            assert!(
                Arc::strong_count(&l0) >= 2,
                "healthy worker 0 listener remains active"
            );
            assert!(
                Arc::strong_count(&l3) >= 2,
                "stalled worker 3 listener stays tracked for future stop/reload"
            );

            let exported_tcp: Vec<usize> = listeners
                .socket_fds()
                .into_iter()
                .filter_map(|s| match s.kind {
                    ExportedKind::Tcp(idx) => Some(idx),
                    _ => None,
                })
                .collect();
            assert_eq!(
                exported_tcp,
                vec![0, 3],
                "exported sockets must preserve exact worker indices without dead sockets"
            );
            let active = listeners.active.get(&8080).expect("port active");
            let ActiveTcp::Workers(entries) = &active.tcp else {
                panic!("expected worker tcp entries");
            };
            let entry_workers: Vec<usize> = entries.iter().map(|&(w, _)| w).collect();
            assert_eq!(entry_workers, vec![0, 3]);

            listeners.stop_all();
            w0.abort();
            w2.abort();
            w3.abort();
        });
    }

    #[test]
    fn reload_does_not_hang_when_a_worker_is_stalled_in_a_synchronous_module() {
        use std::sync::mpsc;

        use caph_http::io::write_all;

        use crate::{
            module::{Module, ModuleRegistry, ModuleRequest, ModuleResponse},
            workers::Workers,
        };

        struct BlockingModule {
            entered: mpsc::Sender<()>,
            release: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
        }
        impl Module for BlockingModule {
            fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
                let _ = self.entered.send(());
                if let Some(rx) = self.release.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                resp.set_status(200);
                resp.body_mut().extend_from_slice(b"released");
            }
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut reg = ModuleRegistry::new();
        reg.register(
            "blocker",
            Arc::new(BlockingModule {
                entered: entered_tx,
                release: std::sync::Mutex::new(Some(release_rx)),
            }),
        );

        let port1 = StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port2 = StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg1 = caph_config::load_str(
            "Caphfile",
            &format!(
                "{{\n  access_log off\n}}\nhttp://localhost:{port1} {{\n  module /block blocker\n}}\n"
            ),
            &|_| None,
        )
        .unwrap();
        let cfg2 = caph_config::load_str(
            "Caphfile",
            &format!(
                "{{\n  access_log off\n}}\nhttp://localhost:{port1} {{\n  module /block blocker\n}}\nhttp://localhost:{port2} {{\n  respond \"new\"\n}}\n"
            ),
            &|_| None,
        )
        .unwrap();

        let shared = Shared::new_with_modules(cfg1, reg).unwrap();
        let workers = Arc::new(Workers::start(2).unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners.reconcile(&shared).await.unwrap();

            // Block one worker inside the synchronous `Module::handle`.
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port1))
                .await
                .unwrap();
            write_all(
                &mut client,
                b"GET /block HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("blocking module must enter");

            // Adding a new port via `reload` calls `Listeners::start` and must
            // complete within the shared 2s worker ready timeout instead of
            // hanging behind the stalled module.
            let t0 = Instant::now();
            listeners.reload(&shared, cfg2).await.unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_secs(4),
                "reload must time out after ~2s when a worker is stalled, got {elapsed:?}"
            );

            let _ = release_tx.send(());
            drop(client);
            listeners.stop_all();
        });
    }

    #[test]
    fn sparse_inherited_tcp_handover_rebinds_missing_worker_slots() {
        use std::os::fd::OwnedFd;

        use caph_http::io::{read_buf, write_all};

        use super::{ExportedKind, InheritedSockets, bind_with};
        use crate::workers::Workers;

        let port = StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = caph_config::load_str(
            "Caphfile",
            &format!("{{\n  access_log off\n}}\nhttp://localhost:{port} {{\n  respond \"handover-ok\"\n}}\n"),
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new(cfg).unwrap();
        let workers = Arc::new(Workers::start(3).unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Simulate a parent whose worker 1 died and had its socket dropped:
            // only workers 0 and 2 are handed over on `[::]:port`.
            let fd0 = OwnedFd::from(bind_with(port, true).unwrap().into_std().unwrap());
            let fd2 = OwnedFd::from(bind_with(port, true).unwrap().into_std().unwrap());
            let inherited = InheritedSockets {
                tcp: vec![(port, 0, fd0), (port, 2, fd2)],
                udp: Vec::new(),
                workers: 3,
            };

            let mut listeners = Listeners::with_workers(Arc::clone(&workers));
            listeners
                .reconcile_inherited(&shared, inherited)
                .await
                .expect("sparse TCP handover must recover missing worker slots");

            let exported_tcp: Vec<usize> = listeners
                .socket_fds()
                .into_iter()
                .filter_map(|s| match (s.port == port, s.kind) {
                    (true, ExportedKind::Tcp(idx)) => Some(idx),
                    _ => None,
                })
                .collect();
            assert_eq!(
                exported_tcp,
                vec![0, 1, 2],
                "child must rebind missing SO_REUSEPORT slot and export full worker set"
            );

            // Serve requests across all 3 workers cleanly.
            for _ in 0..12 {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                write_all(
                    &mut stream,
                    b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut reply = Vec::new();
                while read_buf(&mut stream, &mut reply).await.unwrap() > 0 {}
                assert!(
                    reply.ends_with(b"handover-ok"),
                    "unexpected response: {}",
                    String::from_utf8_lossy(&reply)
                );
            }
            listeners.stop_all();
        });
    }

    #[test]
    fn total_tcp_worker_failure_skips_quic_and_allows_future_reload_rebind() {
        use tokio::{net::TcpListener, sync::mpsc};

        use crate::workers::{WorkerCmd, Workers};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let port = StdListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let (tx0, rx0) = mpsc::unbounded_channel::<WorkerCmd>();
            let (tx1, mut rx1) = mpsc::unbounded_channel::<WorkerCmd>();
            // Worker 0 is dead before send_cmd; worker 1 drops ready without acking.
            drop(rx0);
            let w1 = tokio::spawn(async move {
                if let Some(WorkerCmd::AddListener { spec, ready }) = rx1.recv().await {
                    drop(spec);
                    drop(ready);
                }
            });

            let workers = Arc::new(Workers::with_test_cmd_channels(
                tokio::runtime::Handle::current(),
                vec![tx0, tx1],
            ));
            let config = caph_config::load_str(
                "Caphfile",
                &format!("http://localhost:{port} {{\n  respond \"ok\"\n}}\n"),
                &|_| None,
            )
            .unwrap();
            let shared = Shared::new(config).unwrap();

            let l0 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let l1 = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());

            let mut listeners = Listeners::with_workers(workers);
            listeners
                .start_with_timeout(
                    &shared,
                    port,
                    true,
                    vec![(0, Arc::clone(&l0)), (1, Arc::clone(&l1))],
                    None,
                    Duration::from_millis(80),
                )
                .await;

            assert!(
                !listeners.active.contains_key(&port),
                "total TCP worker failure must not publish an empty Active port"
            );
            assert!(
                listeners.socket_fds().is_empty(),
                "total TCP failure must export neither TCP nor orphaned UDP sockets"
            );
            assert!(
                shared.alt_svc(port).is_none(),
                "total TCP failure must not advertise Alt-Svc"
            );
            // Confirm no UDP socket was bound for QUIC on `port`.
            let probe_udp = caph_sys::bind_udp_dual_stack_reuseport(
                port,
                caph_sys::DEFAULT_UDP_BUF_SIZE,
                caph_sys::DEFAULT_UDP_BUF_SIZE,
                false,
            );
            assert!(
                probe_udp.is_ok(),
                "QUIC UDP port must remain unbound after total TCP failure: {probe_udp:?}"
            );
            drop(probe_udp);

            // Because `self.active` stayed empty, a subsequent `prepare` retries
            // binding `port` cleanly instead of skipping it as already active.
            let prepared = listeners.prepare(&shared.current().config).unwrap();
            assert!(
                prepared.bound.contains_key(&port),
                "future reload prepare must retry binding failed port"
            );

            w1.abort();
        });
    }
}
