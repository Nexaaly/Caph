//! The DNS listener for `acme_dns`: the delegated zone answered over UDP and
//! TCP (RFC 1035 section 4.2, RFC 7766) by `caph_dns`, with the TXT values
//! the ACME manager publishes for DNS-01 (`caph_acme::challenge`).
//!
//! One supervised task owns it. Binding failure is not fatal and not final:
//! the task logs it once, tries again every few seconds, and serves as soon as
//! the port is free. That also covers a live upgrade (`caph upgrade`),
//! whose handover carries the HTTP sockets but not these: the new process
//! takes port 53 over when the old one lets go (logged at info while the old
//! one drains, as an error only after that). It never shares the port:
//! like the HTTP listeners it binds without `SO_REUSEPORT`, so another
//! program answering there is an error, not a silent split of the queries.
//! A reload that changes the port or addresses rebinds.

use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use caph_dns::{
    answer::Zone,
    rrl::Limiter,
    server::{self, Handler, Snapshot},
    wire::Name,
};
use caph_http::io::{Either, race};
use caph_obs::tasks::Heartbeat;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Notify, watch},
    task::JoinHandle,
};

use crate::{
    runtime::Shared,
    supervise::{LOOP_BUDGET, TICK, supervise},
};

/// Between attempts to bind a busy or forbidden port.
const RETRY: Duration = Duration::from_secs(5);
/// Per /24 or /56 of clients: generous for resolvers, tight for floods.
const RATE: u32 = 50;
const BURST: u32 = 100;
const MAX_CLIENTS: usize = 65_536;
const RECEIVE_BUFFER: i32 = 1 << 20;

type Wanted = (u16, Vec<IpAddr>);

/// Whether the listener answers, for `caph status`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Listening {
    /// No `acme_dns`.
    #[default]
    Off,
    On(u16),
    /// Binding failed; retried every few seconds.
    Failed(String),
}

/// Whether this process's listener holds the port now, so what answers
/// there is us (the readiness probe waits for it).
pub fn answering(shared: &Shared) -> bool {
    matches!(
        *shared.dns.lock().unwrap_or_else(|p| p.into_inner()),
        Listening::On(_)
    )
}

fn set(shared: &Shared, state: Listening) {
    *shared.dns.lock().unwrap_or_else(|p| p.into_inner()) = state;
}

/// Child transport tasks owned by [`run`]: stopped and aborted on drop so
/// cancelling or panicking in `dns::run` never leaves bound port-53 sockets
/// orphaned.
struct ChildTasks {
    stop: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl ChildTasks {
    fn new() -> (Self, watch::Receiver<bool>) {
        let (stop, rx) = watch::channel(false);
        (
            ChildTasks {
                stop,
                handles: Vec::new(),
            },
            rx,
        )
    }

    async fn shutdown(&mut self) {
        let _ = self.stop.send(true);
        for mut handle in self.handles.drain(..) {
            if tokio::time::timeout(Duration::from_millis(200), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

impl Drop for ChildTasks {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// Sticky exit flag paired with a `Notify` so a child signalling exit before
/// Tokio marks `JoinHandle::is_finished()` on another thread can never cause a
/// lost wakeup.
#[derive(Default)]
struct ChildExit {
    exited: AtomicBool,
    notify: Notify,
}

impl ChildExit {
    fn signal(&self) {
        self.exited.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    fn has_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }
}

async fn wait_stopped(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_while_serving(
    shared: &Shared,
    wanted: &Wanted,
    reloads: &mut watch::Receiver<u64>,
    beat: &Heartbeat,
    tasks: &ChildTasks,
    child_exit: &ChildExit,
) -> bool {
    loop {
        beat.beat();
        if configured(shared).as_ref() != Some(wanted) {
            return false;
        }
        if child_exit.has_exited() || tasks.handles.iter().any(|t| t.is_finished()) {
            return true;
        }
        let _ = race(wait_reload_or(reloads, TICK), child_exit.notify.notified()).await;
    }
}

/// Waits for either a config reload or `duration` to elapse. If the reload
/// sender is closed, sleeps `duration` instead of busy-spinning.
async fn wait_reload_or(reloads: &mut watch::Receiver<u64>, duration: Duration) {
    let reload = async {
        if reloads.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let _ = race(tokio::time::sleep(duration), reload).await;
}

/// Serves the `acme_dns` zone while one is configured.
pub async fn run(shared: Arc<Shared>, beat: Heartbeat) {
    let mut reported: Option<String> = None;
    let mut reloads = shared.reloads();
    loop {
        beat.beat();
        let Some(wanted) = configured(&shared) else {
            set(&shared, Listening::Off);
            wait_reload_or(&mut reloads, TICK).await;
            continue;
        };
        let sockets = match bind(&wanted) {
            Ok(sockets) => sockets,
            Err(e) => {
                let message = match predecessor(&shared) {
                    // Our own previous process, still draining after an
                    // upgrade: expected, and over within the grace period.
                    true if e.kind() == io::ErrorKind::AddrInUse => format!(
                        "port {} is still held by the previous process; answering once it exits",
                        wanted.0
                    ),
                    _ => bind_problem(wanted.0, &e),
                };
                if reported.as_deref() != Some(message.as_str()) {
                    if predecessor(&shared) {
                        caph_obs::info!("dns: {message}");
                    } else {
                        caph_obs::error!(
                            "dns: {message}; DNS validation cannot work until it can; retrying"
                        );
                    }
                    reported = Some(message.clone());
                }
                set(&shared, Listening::Failed(message));
                wait_reload_or(&mut reloads, RETRY).await;
                continue;
            }
        };
        if reported.take().is_some() {
            caph_obs::info!("dns: answering on port {}", wanted.0);
        }
        set(&shared, Listening::On(wanted.0));
        let handler = handler(Arc::clone(&shared));
        let rrl = Arc::new(Mutex::new(Limiter::new(RATE, BURST, MAX_CLIENTS)));
        let child_exit = Arc::new(ChildExit::default());
        let (mut tasks, stop_rx) = ChildTasks::new();
        for socket in sockets {
            let (handler, rrl) = (Arc::clone(&handler), Arc::clone(&rrl));
            let stop_rx = stop_rx.clone();
            let exit = Arc::clone(&child_exit);
            let handle = match socket {
                Socket::Udp(udp) => {
                    let name = udp.local_addr().map_or_else(
                        |_| format!("dns udp :{}", wanted.0),
                        |addr| format!("dns udp {addr}"),
                    );
                    let log_name = name.clone();
                    supervise(name, LOOP_BUDGET, move |child_beat| {
                        let (udp, handler, rrl) =
                            (Arc::clone(&udp), Arc::clone(&handler), Arc::clone(&rrl));
                        let mut stop = stop_rx.clone();
                        let exit = Arc::clone(&exit);
                        let log_name = log_name.clone();
                        async move {
                            match race(
                                wait_stopped(&mut stop),
                                server::serve_udp(udp, handler, rrl, child_beat),
                            )
                            .await
                            {
                                Either::Left(()) => {}
                                Either::Right(Err(e)) => {
                                    caph_obs::error!("dns: {log_name} stopped: {e}");
                                    exit.signal();
                                }
                                Either::Right(Ok(())) => {
                                    caph_obs::warn!("dns: {log_name} stopped unexpectedly");
                                    exit.signal();
                                }
                            }
                        }
                    })
                }
                Socket::Tcp(tcp) => {
                    let name = tcp.local_addr().map_or_else(
                        |_| format!("dns tcp :{}", wanted.0),
                        |addr| format!("dns tcp {addr}"),
                    );
                    let log_name = name.clone();
                    supervise(name, LOOP_BUDGET, move |child_beat| {
                        let (tcp, handler, rrl) =
                            (Arc::clone(&tcp), Arc::clone(&handler), Arc::clone(&rrl));
                        let mut stop = stop_rx.clone();
                        let exit = Arc::clone(&exit);
                        let log_name = log_name.clone();
                        async move {
                            match race(
                                wait_stopped(&mut stop),
                                server::serve_tcp(tcp, handler, rrl, child_beat),
                            )
                            .await
                            {
                                Either::Left(()) => {}
                                Either::Right(Err(e)) => {
                                    caph_obs::error!("dns: {log_name} stopped: {e}");
                                    exit.signal();
                                }
                                Either::Right(Ok(())) => {
                                    caph_obs::warn!("dns: {log_name} stopped unexpectedly");
                                    exit.signal();
                                }
                            }
                        }
                    })
                }
            };
            tasks.handles.push(handle);
        }
        // Serve until a reload changes where, or a socket loop ended (it
        // only returns if its socket failed), then shut down and bind afresh.
        let child_died =
            wait_while_serving(&shared, &wanted, &mut reloads, &beat, &tasks, &child_exit).await;
        if child_died {
            set(
                &shared,
                Listening::Failed("DNS listener stopped unexpectedly; rebinding".into()),
            );
        }
        // Stop AND await children so their sockets drop before rebinding.
        tasks.shutdown().await;
    }
}

/// Whether a previous process may still hold the port: this one took over
/// from it (`caph upgrade`) within its drain time, plus a margin.
fn predecessor(shared: &Shared) -> bool {
    let grace = shared.current().config.global.timeouts.grace;
    shared
        .upgraded_at()
        .is_some_and(|at| at.elapsed() < grace + RETRY * 2)
}

fn configured(shared: &Shared) -> Option<Wanted> {
    let runtime = shared.current();
    let dns = runtime.config.global.acme.dns.as_ref()?;
    Some((dns.port, dns.listen.clone()))
}

enum Socket {
    Udp(Arc<UdpSocket>),
    Tcp(Arc<TcpListener>),
}

/// UDP and TCP on every address (dual stack), or on each listed one.
fn bind((port, listen): &Wanted) -> io::Result<Vec<Socket>> {
    let addresses: Vec<SocketAddr> = if listen.is_empty() {
        vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, *port))]
    } else {
        listen
            .iter()
            .map(|ip| SocketAddr::new(*ip, *port))
            .collect()
    };
    let mut sockets = Vec::new();
    for address in addresses {
        let udp = if listen.is_empty() {
            caph_sys::bind_udp_dual_stack(*port, RECEIVE_BUFFER)?
        } else {
            let udp = std::net::UdpSocket::bind(address)?;
            udp.set_nonblocking(true)?;
            udp
        };
        sockets.push(Socket::Udp(Arc::new(UdpSocket::from_std(udp)?)));
        let tcp = if listen.is_empty() {
            crate::listeners::bind(*port)?
        } else {
            let tcp = std::net::TcpListener::bind(address)?;
            tcp.set_nonblocking(true)?;
            TcpListener::from_std(tcp)?
        };
        sockets.push(Socket::Tcp(Arc::new(tcp)));
    }
    Ok(sockets)
}

fn bind_problem(port: u16, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => format!(
            "cannot bind port {port}: {e} (ports below 1024 need CAP_NET_BIND_SERVICE or root)"
        ),
        io::ErrorKind::AddrInUse => {
            format!("port {port} is in use by another program (a local resolver?)")
        }
        _ => format!("cannot bind port {port}: {e}"),
    }
}

/// Each query sees the zone as configured now and the values published now.
/// The compiled zone snapshot is cached across packets and rebuilt only when
/// the DNS settings or published base set changes.
fn handler(shared: Arc<Shared>) -> Handler {
    struct Cached {
        dns: Option<caph_acme::DnsSettings>,
        bases: Vec<String>,
        snapshot: Arc<Snapshot>,
    }
    let cache = std::sync::Mutex::new(None::<Cached>);
    Arc::new(move || {
        let dns = shared.acme.dns_settings();
        let bases = shared.acme.dns_bases();
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.dns == dns
            && cached.bases == bases
        {
            return Arc::clone(&cached.snapshot);
        }
        let zone_text = dns
            .as_ref()
            .map_or("invalid", |d| d.zone.as_str())
            .to_owned();
        let zone = zone(dns.as_ref(), &bases);
        let challenges = Arc::clone(&shared.acme.challenges);
        let labels = zone_text.split('.').count();
        let snapshot = Arc::new(Snapshot {
            zone: Arc::new(zone),
            txt: Arc::new(move |name: &Name| {
                // `<base>.<zone>`: the labels before the zone's are the base.
                let keep = name.0.len().saturating_sub(labels);
                let base = name.0[..keep]
                    .iter()
                    .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join(".");
                challenges
                    .dns01_txt(&base)
                    .into_iter()
                    .map(String::into_bytes)
                    .collect()
            }),
        });
        *guard = Some(Cached {
            dns,
            bases,
            snapshot: Arc::clone(&snapshot),
        });
        snapshot
    })
}

/// The zone and its published owner names (`<base>.<zone>` for every base
/// DNS-01 is wanted for), so a name we answer for is never NXDOMAIN.
fn zone(dns: Option<&caph_acme::DnsSettings>, bases: &[String]) -> Zone {
    let fallback = || {
        let name = Name::parse("invalid").expect("static name");
        Zone::new(name.clone(), name.clone(), name, Vec::new()).expect("static zone")
    };
    let Some(dns) = dns else {
        return fallback();
    };
    let parsed = (|| {
        let apex = Name::parse(&dns.zone).ok()?;
        let ns = Name::parse(&dns.ns).ok()?;
        // RFC 2142: the conventional mailbox for a zone's operator.
        let mailbox = Name::parse(&format!("hostmaster.{}", dns.zone)).ok()?;
        let names = bases
            .iter()
            .filter_map(|base| Name::parse(&format!("{base}.{}", dns.zone)).ok())
            .collect();
        Zone::new(apex, ns, mailbox, names).ok()
    })();
    parsed.unwrap_or_else(|| {
        caph_obs::error!(
            "dnsValidation zone `{}` (ns `{}`) could not be compiled; answering REFUSED",
            dns.zone,
            dns.ns
        );
        fallback()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn free_udp_and_tcp_port() -> u16 {
        for _ in 0..32 {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                && std::net::TcpListener::bind(("127.0.0.2", port)).is_ok()
                && std::net::UdpSocket::bind(("127.0.0.2", port)).is_ok()
            {
                return port;
            }
        }
        panic!("could not reserve a free TCP+UDP port");
    }

    fn dns_config(port: u16, listen: &str) -> caph_config::Config {
        let src = format!(
            "{{\n  dnsValidation acme.example.test {{\n    port {port}\n    listen {listen}\n  }}\n}}\nhttp://example.test:8080 {{\n  reply \"ok\"\n}}\n"
        );
        caph_config::load_str("Caphfile", &src, &|_| None).unwrap()
    }

    #[test]
    fn dropped_reloads_sender_does_not_busy_spin() {
        block_on(async {
            let (tx, mut rx) = watch::channel(1u64);
            drop(tx);
            let started = Instant::now();
            wait_reload_or(&mut rx, Duration::from_millis(60)).await;
            assert!(
                started.elapsed() >= Duration::from_millis(45),
                "closed reloads channel must sleep instead of spinning: {:?}",
                started.elapsed()
            );
        });
    }

    #[test]
    fn dropping_dns_run_aborts_children_and_frees_bound_port() {
        block_on(async {
            let port = free_udp_and_tcp_port();
            let shared = Shared::new(dns_config(port, "127.0.0.1")).unwrap();
            let handle = tokio::spawn(run(Arc::clone(&shared), Heartbeat::detached()));
            for _ in 0..100 {
                if answering(&shared) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(answering(&shared), "dns listener bound port {port}");

            handle.abort();
            let _ = handle.await;

            // Give aborted child tasks a scheduler turn to drop their sockets.
            let mut rebound = false;
            for _ in 0..50 {
                if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
                    && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                {
                    rebound = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                rebound,
                "dropping dns::run must abort child tasks and free port {port}"
            );
        });
    }

    #[test]
    fn reload_rebinds_without_addr_in_use() {
        block_on(async {
            let port_a = free_udp_and_tcp_port();
            let port_b = free_udp_and_tcp_port();
            let shared = Shared::new(dns_config(port_a, "127.0.0.1")).unwrap();
            let handle = tokio::spawn(run(Arc::clone(&shared), Heartbeat::detached()));
            for _ in 0..100 {
                if *shared.dns.lock().unwrap() == Listening::On(port_a) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(*shared.dns.lock().unwrap(), Listening::On(port_a));

            // Rebind to port_b, then immediately back to port_a; awaiting child
            // shutdown avoids any AddrInUse race on the loopback addresses.
            shared.reload(dns_config(port_b, "127.0.0.1")).unwrap();
            for _ in 0..100 {
                if *shared.dns.lock().unwrap() == Listening::On(port_b) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(*shared.dns.lock().unwrap(), Listening::On(port_b));

            // Reload changing listen list while keeping port_b forces a same-port rebind.
            shared
                .reload(dns_config(port_b, "127.0.0.1 127.0.0.2"))
                .unwrap();
            let mut rebound_second_addr = false;
            for _ in 0..100 {
                let state = shared.dns.lock().unwrap().clone();
                assert!(
                    !matches!(state, Listening::Failed(_)),
                    "same-port rebind must not fail with AddrInUse: {state:?}"
                );
                if state == Listening::On(port_b)
                    && std::net::TcpListener::bind(("127.0.0.2", port_b)).is_err()
                {
                    rebound_second_addr = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                rebound_second_addr,
                "same-port rebind must finish binding 127.0.0.2:{port_b}"
            );

            handle.abort();
            let _ = handle.await;
        });
    }

    #[test]
    fn unexpected_child_exit_wakes_immediately_even_before_join_handle_finishes() {
        block_on(async {
            let port = free_udp_and_tcp_port();
            let shared = Shared::new(dns_config(port, "127.0.0.1")).unwrap();
            let wanted = configured(&shared).unwrap();
            set(&shared, Listening::On(port));
            let mut reloads = shared.reloads();
            let child_exit = Arc::new(ChildExit::default());
            let (mut tasks, stop_rx) = ChildTasks::new();
            let release = Arc::new(Notify::new());

            // Simulate the exact race where a child signals exit BEFORE Tokio
            // marks `JoinHandle::is_finished()` on another thread.
            let exit_for_child = Arc::clone(&child_exit);
            let release_for_child = Arc::clone(&release);
            let handle = supervise("dns test child", LOOP_BUDGET, move |_| {
                let mut stop = stop_rx.clone();
                let exit = Arc::clone(&exit_for_child);
                let release = Arc::clone(&release_for_child);
                async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    exit.signal();
                    // Keep the JoinHandle alive until `shutdown` sends `stop`
                    // or `release` fires so `is_finished()` is definitely false
                    // when the parent wakes!
                    let _ = race(wait_stopped(&mut stop), release.notified()).await;
                }
            });
            tasks.handles.push(handle);

            let started = Instant::now();
            let died = wait_while_serving(
                &shared,
                &wanted,
                &mut reloads,
                &Heartbeat::detached(),
                &tasks,
                &child_exit,
            )
            .await;
            assert!(died, "must report child death");
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "unexpected child exit must wake immediately, not wait 30s TICK: {:?}",
                started.elapsed()
            );
            assert!(
                !tasks.handles[0].is_finished(),
                "woke via ChildExit atomic flag even while JoinHandle was still unfinished"
            );
            set(
                &shared,
                Listening::Failed("DNS listener stopped unexpectedly; rebinding".into()),
            );
            assert!(!answering(&shared));
            release.notify_one();
            tasks.shutdown().await;
        });
    }
}
