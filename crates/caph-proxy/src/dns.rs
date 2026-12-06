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
    sync::{Arc, Mutex},
    time::Duration,
};

use caph_dns::{
    answer::Zone,
    rrl::Limiter,
    server::{self, Handler, Snapshot},
    wire::Name,
};
use caph_http::io::race;
use caph_obs::tasks::Heartbeat;
use tokio::net::{TcpListener, UdpSocket};

use crate::{runtime::Shared, supervise::TICK};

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

/// Serves the `acme_dns` zone while one is configured.
pub async fn run(shared: Arc<Shared>, beat: Heartbeat) {
    let mut reported: Option<String> = None;
    let mut reloads = shared.reloads();
    // Until a reload, or the heartbeat's tick. A reload that turns
    // `acme_dns` on, or moves it, takes effect at once.
    let mut wait = async move || {
        let _ = race(tokio::time::sleep(TICK), reloads.changed()).await;
    };
    loop {
        beat.beat();
        let Some(wanted) = configured(&shared) else {
            set(&shared, Listening::Off);
            wait().await;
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
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        if reported.take().is_some() {
            caph_obs::info!("dns: answering on port {}", wanted.0);
        }
        set(&shared, Listening::On(wanted.0));
        let handler = handler(Arc::clone(&shared));
        let rrl = Arc::new(Mutex::new(Limiter::new(RATE, BURST, MAX_CLIENTS)));
        let mut tasks = Vec::new();
        for socket in sockets {
            let (handler, rrl, beat) = (Arc::clone(&handler), Arc::clone(&rrl), beat.clone());
            tasks.push(match socket {
                Socket::Udp(udp) => tokio::spawn(async move {
                    let _ = server::serve_udp(udp, handler, rrl, beat).await;
                }),
                Socket::Tcp(tcp) => tokio::spawn(async move {
                    let _ = server::serve_tcp(tcp, handler, rrl, beat).await;
                }),
            });
        }
        // Serve until a reload changes where, or a socket loop ended (it
        // only returns if its socket failed), then bind afresh.
        loop {
            wait().await;
            beat.beat();
            if configured(&shared).as_ref() != Some(&wanted)
                || tasks.iter().any(|t| t.is_finished())
            {
                break;
            }
        }
        for task in tasks {
            task.abort();
        }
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
