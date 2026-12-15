//! Whether each base is ready for DNS-01 (RFC 8555 section 8.4), and if not,
//! which link of the chain is broken: the probe behind [`Readiness`].
//!
//! The chain the CA follows: `_acme-challenge.<base>` (the operator's
//! signpost) `CNAME <base>.<zone>`, the zone delegated (`NS`) to our name
//! server, which answers the TXT values [`Challenges`] holds. The probe
//! publishes a fresh random value and resolves the signpost the way the CA
//! will, through a recursive resolver. Any value it published in the last
//! 24 hours proves the chain, since resolvers may keep an answer longer than
//! its one-second TTL. When the value does not come back, [`diagnose`] names
//! the first broken link, so the operator gets one instruction, not a guess.
//!
//! Timeouts and SERVFAIL are inconclusive: the previous verdict stands and
//! the probe retries in 30 seconds, doubling while it stays inconclusive (a
//! DNS host that always answers SERVFAIL for underscore names, like
//! sslip.io's, must not be asked twice a minute forever) up to the not-ready
//! interval. A base not ready is probed again every 10 minutes (a resolver may
//! cache the missing record that long; one.com uses 600 seconds), a ready one
//! every 6 hours.

use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use caph_dns::{
    resolve::{Outcome, Resolver},
    wire::{self, Data, Name},
};
use caph_http::io::race;
use caph_obs::tasks::Heartbeat;

use crate::manager::{DnsSettings, Manager, Readiness};

const READY_AGAIN: Duration = Duration::from_secs(6 * 60 * 60);
const NOT_READY_AGAIN: Duration = Duration::from_secs(10 * 60);
const INCONCLUSIVE_AGAIN: Duration = Duration::from_secs(30);
/// How long a published probe value still proves the chain.
const TOKEN_MEMORY: Duration = Duration::from_secs(24 * 60 * 60);
/// The loop's longest sleep, so its heartbeat stays fresh.
const TICK: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diagnosis {
    Ready,
    NotReady(String),
    Inconclusive(String),
}

/// How often a probe waiting for our DNS listener looks again.
const LISTENER_POLL: Duration = Duration::from_secs(1);

/// Probes every base the manager wants DNS-01 for, forever, while
/// `answering` says this process's DNS listener holds the port. Probing
/// before that asks whoever answers there instead: during a live upgrade the
/// old process, which does not know the new process's probe values and
/// would make every base look broken.
pub async fn run(manager: Arc<Manager>, beat: Heartbeat, answering: impl Fn() -> bool) {
    let mut due: BTreeMap<String, Instant> = BTreeMap::new();
    let mut tokens: BTreeMap<String, VecDeque<(Instant, String)>> = BTreeMap::new();
    // Inconclusive results in a row, per base.
    let mut inconclusive: BTreeMap<String, u32> = BTreeMap::new();
    let mut last_dns_gen: Option<u64> = None;
    loop {
        beat.beat();
        let (dns_gen, dns, bases) = manager.dns_snapshot();
        if last_dns_gen != Some(dns_gen) {
            // DnsSettings changed (zone, NS, or resolver): discard the old
            // schedule and probe tokens so every base is re-checked right away.
            due.clear();
            tokens.clear();
            inconclusive.clear();
            last_dns_gen = Some(dns_gen);
        }
        let Some(dns) = dns else {
            let _ = race(tokio::time::sleep(TICK), manager.dns_wake().notified()).await;
            continue;
        };
        if !answering() {
            let _ = race(
                tokio::time::sleep(LISTENER_POLL),
                manager.dns_wake().notified(),
            )
            .await;
            continue;
        }
        let resolver = match dns.resolver {
            Some(address) => Resolver::new(vec![address]),
            None => match tokio::task::spawn_blocking(Resolver::system).await {
                Ok(Ok(resolver)) => resolver,
                Ok(Err(e)) => {
                    caph_obs::warn!("acme: no resolver for DNS readiness checks: {e:?}");
                    let _ = race(tokio::time::sleep(TICK), manager.dns_wake().notified()).await;
                    continue;
                }
                Err(e) => {
                    caph_obs::warn!("acme: system resolver lookup task failed: {e}");
                    let _ = race(tokio::time::sleep(TICK), manager.dns_wake().notified()).await;
                    continue;
                }
            },
        };
        due.retain(|base, _| bases.contains(base));
        tokens.retain(|base, _| bases.contains(base));
        inconclusive.retain(|base, _| bases.contains(base));
        let now = Instant::now();
        let mut reloaded = false;
        for base in &bases {
            if due.get(base).is_some_and(|at| *at > now) {
                continue;
            }
            if manager.dns_generation() != dns_gen {
                reloaded = true;
                break;
            }
            beat.beat();
            let value = random_value();
            let recent = tokens.entry(base.clone()).or_default();
            recent.retain(|(at, _)| at.elapsed() < TOKEN_MEMORY);
            recent.push_back((Instant::now(), value.clone()));
            let expected: Vec<String> = recent.iter().map(|(_, v)| v.clone()).collect();
            let published = manager.challenges.publish_txt(base, value);
            let diagnosis = diagnose(&resolver, &dns, base, &expected).await;
            drop(published);
            if manager.dns_generation() != dns_gen {
                reloaded = true;
                break;
            }
            let again = match diagnosis {
                Diagnosis::Ready => {
                    inconclusive.remove(base);
                    if !manager.set_readiness_for(dns_gen, base, Readiness::Ready) {
                        reloaded = true;
                        break;
                    }
                    READY_AGAIN
                }
                Diagnosis::NotReady(why) => {
                    inconclusive.remove(base);
                    if !manager.set_readiness_for(dns_gen, base, Readiness::NotReady(why)) {
                        reloaded = true;
                        break;
                    }
                    NOT_READY_AGAIN
                }
                Diagnosis::Inconclusive(why) => {
                    caph_obs::debug!("acme: DNS readiness of {base} inconclusive: {why}");
                    let streak = inconclusive.entry(base.clone()).or_default();
                    *streak += 1;
                    inconclusive_again(*streak)
                }
            };
            due.insert(base.clone(), Instant::now() + again);
        }
        if reloaded {
            continue;
        }
        let next = due
            .values()
            .map(|at| at.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(TICK)
            .clamp(Duration::from_secs(1), TICK);
        let _ = race(tokio::time::sleep(next), manager.dns_wake().notified()).await;
    }
}

/// 30 seconds after the first inconclusive probe in a row, doubling up to
/// the not-ready interval.
fn inconclusive_again(streak: u32) -> Duration {
    INCONCLUSIVE_AGAIN
        .saturating_mul(1 << streak.saturating_sub(1).min(8))
        .min(NOT_READY_AGAIN)
}

/// A fresh probe value, shaped like a DNS-01 record value.
fn random_value() -> String {
    let mut bytes = [0u8; 32];
    // The system RNG failing is not recoverable anywhere else either.
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the system random number generator works");
    caph_codec::base64::encode_url(&bytes)
}

/// One link of the chain, checked on its own: by [`diagnose`] in order, and
/// by `caph check` to print a line per link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link<T = ()> {
    Ok(T),
    /// Broken, with the instruction that fixes it.
    Broken(String),
    /// The lookup itself failed; nothing is known.
    Unknown(String),
}

/// Whether `_acme-challenge.<base>` leads to one of the `expected` values,
/// and if not, the first broken link.
pub async fn diagnose(
    resolver: &Resolver,
    dns: &DnsSettings,
    base: &str,
    expected: &[String],
) -> Diagnosis {
    // The whole chain, as the CA's resolver will follow it.
    if let Ok(signpost) = Name::parse(&format!("_acme-challenge.{base}")) {
        match resolver.lookup_following(&signpost, wire::TXT).await {
            Ok(Outcome::Records(records))
                if txt_values(&records).any(|v| expected.contains(&v)) =>
            {
                return Diagnosis::Ready;
            }
            Ok(Outcome::Timeout) => {
                return Diagnosis::Inconclusive("the resolver timed out".into());
            }
            Err(e) => return Diagnosis::Inconclusive(format!("lookup failed: {e:?}")),
            _ => {}
        }
    }
    let verdict = |link: Link<()>| match link {
        Link::Ok(()) => None,
        Link::Broken(why) => Some(Diagnosis::NotReady(why)),
        Link::Unknown(why) => Some(Diagnosis::Inconclusive(why)),
    };
    if let Some(verdict) = verdict(signpost(resolver, dns, base).await) {
        return verdict;
    }
    let ip = match delegation(resolver, dns).await {
        Link::Ok(ip) => ip,
        Link::Broken(why) => return Diagnosis::NotReady(why),
        Link::Unknown(why) => return Diagnosis::Inconclusive(why),
    };
    match name_server(resolver, dns, base, SocketAddr::new(ip, 53), expected).await {
        Link::Ok(()) => Diagnosis::Inconclusive(
            "every link answers correctly but resolvers do not show it yet".into(),
        ),
        link => verdict(link).expect("not Ok"),
    }
}

/// The operator's signpost: `_acme-challenge.<base> CNAME <base>.<zone>.`
pub async fn signpost(resolver: &Resolver, dns: &DnsSettings, base: &str) -> Link {
    let target = format!("{base}.{}", dns.zone);
    let (Ok(signpost), Ok(target_name)) = (
        Name::parse(&format!("_acme-challenge.{base}")),
        Name::parse(&target),
    ) else {
        return Link::Broken(format!("`{target}` is not a valid DNS name"));
    };
    let add = format!("add the DNS record `_acme-challenge.{base} CNAME {target}.`");
    match resolver.lookup(&signpost, wire::CNAME, None).await {
        Ok(Outcome::Records(records)) => {
            let points = records.iter().find_map(|r| match &r.data {
                Data::Name(name) if r.kind == wire::CNAME => Some(name.clone()),
                _ => None,
            });
            match points {
                Some(name) if name.eq_dns(&target_name) => Link::Ok(()),
                Some(name) => Link::Broken(format!(
                    "_acme-challenge.{base} points to {name}, not {target}: change it to `CNAME {target}.`"
                )),
                None => Link::Broken(format!("_acme-challenge.{base} is not a CNAME: {add}")),
            }
        }
        Ok(Outcome::NxDomain | Outcome::NoData) => Link::Broken(format!(
            "{add} (a resolver may remember that it was missing for up to 10 minutes)"
        )),
        Ok(other) => Link::Unknown(format!("CNAME lookup: {other:?}")),
        Err(e) => Link::Unknown(format!("CNAME lookup failed: {e:?}")),
    }
}

/// The zone's delegation to our name server, and that server's address.
pub async fn delegation(resolver: &Resolver, dns: &DnsSettings) -> Link<IpAddr> {
    let Ok(zone) = Name::parse(&dns.zone) else {
        return Link::Broken(format!("`{}` is not a valid DNS name", dns.zone));
    };
    match resolver.lookup(&zone, wire::NS, None).await {
        Ok(Outcome::Records(records))
            if records.iter().any(|r| {
                matches!(&r.data, Data::Name(n) if r.kind == wire::NS && n.to_string().eq_ignore_ascii_case(&dns.ns))
            }) => {}
        Ok(Outcome::Records(_) | Outcome::NxDomain | Outcome::NoData) => {
            return Link::Broken(format!(
                "the zone {} is not delegated to {}: add `{} NS {}.` and an A record for {}",
                dns.zone, dns.ns, dns.zone, dns.ns, dns.ns
            ));
        }
        Ok(other) => return Link::Unknown(format!("NS lookup: {other:?}")),
        Err(e) => return Link::Unknown(format!("NS lookup failed: {e:?}")),
    }
    // A DS record makes validating resolvers demand signatures we never make
    // (RFC 4035 section 5), which fails every lookup.
    if let Ok(Outcome::Records(records)) = resolver.lookup(&zone, wire::DS, None).await
        && records.iter().any(|r| r.kind == wire::DS)
    {
        return Link::Broken(format!(
            "a DS record exists for {}: Caph does not sign the zone, so validating resolvers reject its answers; remove the DS record",
            dns.zone
        ));
    }
    let address = match Name::parse(&dns.ns) {
        Ok(ns) => {
            let v4 = match resolver.lookup_following(&ns, wire::A).await {
                Ok(Outcome::Records(records)) => records.iter().find_map(|r| match r.data {
                    Data::A(ip) => Some(IpAddr::V4(ip)),
                    _ => None,
                }),
                Ok(Outcome::NxDomain | Outcome::NoData) => None,
                Ok(other) => return Link::Unknown(format!("A lookup of {}: {other:?}", dns.ns)),
                Err(e) => return Link::Unknown(format!("A lookup of {} failed: {e:?}", dns.ns)),
            };
            match v4 {
                Some(ip) => Some(ip),
                // Fall back to AAAA so IPv6-only `acme_dns` servers work too.
                None => match resolver.lookup_following(&ns, wire::AAAA).await {
                    Ok(Outcome::Records(records)) => records.iter().find_map(|r| match r.data {
                        Data::AAAA(ip) => Some(IpAddr::V6(ip)),
                        _ => None,
                    }),
                    Ok(Outcome::NxDomain | Outcome::NoData) => None,
                    Ok(other) => {
                        return Link::Unknown(format!("AAAA lookup of {}: {other:?}", dns.ns));
                    }
                    Err(e) => {
                        return Link::Unknown(format!("AAAA lookup of {} failed: {e:?}", dns.ns));
                    }
                },
            }
        }
        Err(_) => None,
    };
    match address {
        // Always refuse unspecified/multicast/broadcast/IPv4-mapped targets.
        // When using the system resolver or a public custom resolver (e.g.
        // `resolver 9.9.9.9`), also refuse non-global/loopback/link-local/
        // private NS A/AAAA addresses so poisoned records cannot bounce port 53
        // probes internally. Local/private test resolvers keep loopback
        // reachable.
        Some(ip)
            if crate::client::is_always_disallowed_ip(ip)
                || (dns
                    .resolver
                    .is_none_or(|r| crate::client::is_global_ip(r.ip()))
                    && !crate::client::is_global_ip(ip)) =>
        {
            Link::Broken(format!(
                "{} resolves to non-global address {ip}: point its A or AAAA record at this server's public address",
                dns.ns
            ))
        }
        Some(ip) => Link::Ok(ip),
        None => Link::Broken(format!(
            "{} has no A or AAAA record: add one pointing at this server",
            dns.ns
        )),
    }
}

/// Our name server at `server` (its address, port 53), asked directly for
/// `<base>.<zone>`. With
/// `expected` values it must answer one of them (only this process knows
/// them); without, any authoritative answer shows the zone is served there.
pub async fn name_server(
    resolver: &Resolver,
    dns: &DnsSettings,
    base: &str,
    server: SocketAddr,
    expected: &[String],
) -> Link {
    let ip = server.ip();
    let Ok(name) = Name::parse(&format!("{base}.{}", dns.zone)) else {
        return Link::Broken(format!("`{base}.{}` is not a valid DNS name", dns.zone));
    };
    match resolver.lookup(&name, wire::TXT, Some(server)).await {
        Ok(Outcome::Timeout) => Link::Broken(format!(
            "the name server {} ({ip}) does not answer: is Caph running there, with port 53 (UDP and TCP) open to the internet?",
            dns.ns
        )),
        Ok(Outcome::Records(records))
            if expected.is_empty() || txt_values(&records).any(|v| expected.contains(&v)) =>
        {
            Link::Ok(())
        }
        // Without values, NODATA or NXDOMAIN still come from a server that
        // holds the zone (a running server with another config); REFUSED
        // would not.
        Ok(Outcome::NoData | Outcome::NxDomain) if expected.is_empty() => Link::Ok(()),
        Ok(other) => Link::Broken(format!(
            "{} ({ip}) answers, but not as this server ({other:?}): does its A record point here?",
            dns.ns
        )),
        Err(e) => Link::Unknown(format!("asking {ip}: {e:?}")),
    }
}

/// Every TXT value, its character-strings joined (RFC 1035 section 3.3.14).
fn txt_values(records: &[wire::Record]) -> impl Iterator<Item = String> + '_ {
    records.iter().filter_map(|r| match &r.data {
        Data::Txt(strings) if r.kind == wire::TXT => {
            Some(String::from_utf8_lossy(&strings.concat()).into_owned())
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inconclusive_base_backs_off_to_the_not_ready_interval() {
        let secs: Vec<u64> = (1..=7).map(|n| inconclusive_again(n).as_secs()).collect();
        assert_eq!(secs, [30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(inconclusive_again(u32::MAX), NOT_READY_AGAIN);
    }

    #[test]
    fn delegation_falls_back_to_aaaa_when_ns_has_no_a_record() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            let v6: std::net::Ipv6Addr = "2001:db8::53".parse().unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                for _ in 0..4 {
                    let Ok(Ok((n, peer))) =
                        tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                            .await
                    else {
                        break;
                    };
                    let mut msg = wire::parse(&buf[..n]).unwrap();
                    let q = msg.questions[0].clone();
                    msg.header.flags = 0x8000;
                    msg.header.ar = 0;
                    msg.additional.clear();
                    let answer = if q.kind == wire::NS {
                        Some(wire::Record {
                            name: q.name.clone(),
                            kind: wire::NS,
                            class: 1,
                            ttl: 60,
                            data: Data::Name(Name::parse("ns.example.test").unwrap()),
                        })
                    } else if q.kind == wire::AAAA {
                        Some(wire::Record {
                            name: q.name.clone(),
                            kind: wire::AAAA,
                            class: 1,
                            ttl: 60,
                            data: Data::AAAA(v6),
                        })
                    } else {
                        None
                    };
                    msg.header.an = u16::from(answer.is_some());
                    let mut out = Vec::new();
                    msg.header.write(&mut out);
                    wire::put_name(&mut out, &q.name).unwrap();
                    out.extend(q.kind.to_be_bytes());
                    out.extend(1u16.to_be_bytes());
                    if let Some(rec) = answer {
                        wire::put_record(&mut out, &rec, None).unwrap();
                    }
                    let _ = sock.send_to(&out, peer).await;
                }
            });
            let resolver = Resolver::new(vec![addr]);
            let dns = DnsSettings {
                zone: "acme.example.test".into(),
                ns: "ns.example.test".into(),
                wildcard: Vec::new(),
                resolver: Some(addr),
            };
            assert_eq!(delegation(&resolver, &dns).await, Link::Ok(IpAddr::V6(v6)));
            server.await.unwrap();
        });
    }

    #[test]
    fn delegation_rejects_non_global_ns_ips_for_system_and_public_resolvers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for (ip, expect_public_ok, expect_local_ok) in [
                ("127.0.0.1".parse::<IpAddr>().unwrap(), false, true),
                ("169.254.169.254".parse::<IpAddr>().unwrap(), false, true),
                ("10.0.0.1".parse::<IpAddr>().unwrap(), false, true),
                ("0.0.0.0".parse::<IpAddr>().unwrap(), false, false),
                ("224.0.0.1".parse::<IpAddr>().unwrap(), false, false),
                ("::1".parse::<IpAddr>().unwrap(), false, true),
                ("fe80::1".parse::<IpAddr>().unwrap(), false, true),
                ("::".parse::<IpAddr>().unwrap(), false, false),
                ("ff02::1".parse::<IpAddr>().unwrap(), false, false),
                ("2002:7f00:0001::1".parse::<IpAddr>().unwrap(), false, true),
                ("93.184.216.34".parse::<IpAddr>().unwrap(), true, true),
                ("2606:4700::53".parse::<IpAddr>().unwrap(), true, true),
            ] {
                let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = sock.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    while let Ok(Ok((n, peer))) =
                        tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await
                    {
                        let mut msg = wire::parse(&buf[..n]).unwrap();
                        let q = msg.questions[0].clone();
                        msg.header.flags = 0x8000;
                        msg.header.ar = 0;
                        msg.additional.clear();
                        let answer = match (q.kind, ip) {
                            (wire::NS, _) => Some(wire::Record {
                                name: q.name.clone(),
                                kind: wire::NS,
                                class: 1,
                                ttl: 60,
                                data: Data::Name(Name::parse("ns.example.test").unwrap()),
                            }),
                            (wire::A, IpAddr::V4(v4)) => Some(wire::Record {
                                name: q.name.clone(),
                                kind: wire::A,
                                class: 1,
                                ttl: 60,
                                data: Data::A(v4),
                            }),
                            (wire::AAAA, IpAddr::V6(v6)) => Some(wire::Record {
                                name: q.name.clone(),
                                kind: wire::AAAA,
                                class: 1,
                                ttl: 60,
                                data: Data::AAAA(v6),
                            }),
                            _ => None,
                        };
                        msg.header.an = u16::from(answer.is_some());
                        let mut out = Vec::new();
                        msg.header.write(&mut out);
                        wire::put_name(&mut out, &q.name).unwrap();
                        out.extend(q.kind.to_be_bytes());
                        out.extend(1u16.to_be_bytes());
                        if let Some(rec) = answer {
                            wire::put_record(&mut out, &rec, None).unwrap();
                        }
                        let _ = sock.send_to(&out, peer).await;
                    }
                });
                let resolver = Resolver::new(vec![addr]);
                for (configured, expect_ok) in [
                    (None, expect_public_ok),
                    (Some("9.9.9.9:53".parse().unwrap()), expect_public_ok),
                    (Some(addr), expect_local_ok),
                ] {
                    let dns = DnsSettings {
                        zone: "acme.example.test".into(),
                        ns: "ns.example.test".into(),
                        wildcard: Vec::new(),
                        resolver: configured,
                    };
                    let got = delegation(&resolver, &dns).await;
                    if expect_ok {
                        assert_eq!(
                            got,
                            Link::Ok(ip),
                            "expected {ip} to succeed (resolver={configured:?})"
                        );
                    } else {
                        assert!(
                            matches!(got, Link::Broken(ref why) if why.contains("non-global address")),
                            "expected {ip} to be rejected (resolver={configured:?}), got {got:?}"
                        );
                    }
                }
                server.abort();
            }
        });
    }

    #[test]
    fn reloading_dns_settings_invalidates_probe_schedule_and_reprobes_immediately() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let manager = Manager::new(Arc::new(caph_tls::CertStore::new()));
            let settings = crate::manager::Settings {
                directory: "https://ca.test/dir".into(),
                email: None,
                profile: None,
                ca_root: None,
                storage: crate::storage::Storage::new("/nonexistent"),
            };

            // Resolver A returns NXDOMAIN for everything -> NotReady (10m due).
            let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr_a = sock_a.local_addr().unwrap();
            let server_a = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock_a.recv_from(&mut buf).await {
                    let mut msg = wire::parse(&buf[..n]).unwrap();
                    let q = msg.questions[0].clone();
                    msg.header.flags = 0x8003; // QR | NXDOMAIN
                    msg.header.an = 0;
                    msg.header.ns = 0;
                    msg.header.ar = 0;
                    let mut out = Vec::new();
                    msg.header.write(&mut out);
                    wire::put_name(&mut out, &q.name).unwrap();
                    out.extend(q.kind.to_be_bytes());
                    out.extend(1u16.to_be_bytes());
                    let _ = sock_a.send_to(&out, peer).await;
                }
            });

            // Resolver B returns the manager's published TXT value -> Ready.
            let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr_b = sock_b.local_addr().unwrap();
            let challenges = Arc::clone(&manager.challenges);
            let server_b = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock_b.recv_from(&mut buf).await {
                    let mut msg = wire::parse(&buf[..n]).unwrap();
                    let q = msg.questions[0].clone();
                    let values = challenges.dns01_txt("example.test");
                    msg.header.flags = 0x8000;
                    msg.header.an = values.len() as u16;
                    msg.header.ns = 0;
                    msg.header.ar = 0;
                    let mut out = Vec::new();
                    msg.header.write(&mut out);
                    wire::put_name(&mut out, &q.name).unwrap();
                    out.extend(q.kind.to_be_bytes());
                    out.extend(1u16.to_be_bytes());
                    for value in values {
                        let rec = wire::Record {
                            name: q.name.clone(),
                            kind: wire::TXT,
                            class: 1,
                            ttl: 1,
                            data: Data::Txt(vec![value.into_bytes()]),
                        };
                        wire::put_record(&mut out, &rec, None).unwrap();
                    }
                    let _ = sock_b.send_to(&out, peer).await;
                }
            });

            let dns_a = DnsSettings {
                zone: "acme.example.test".into(),
                ns: "ns.example.test".into(),
                wildcard: Vec::new(),
                resolver: Some(addr_a),
            };
            manager.configure(settings.clone(), vec!["*.example.test".into()], Some(dns_a));
            let probe = tokio::spawn(run(Arc::clone(&manager), Heartbeat::detached(), || true));

            for _ in 0..100 {
                if matches!(
                    manager.dns_readiness().as_slice(),
                    [(_, Readiness::NotReady(_))]
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(matches!(
                manager.dns_readiness().as_slice(),
                [(_, Readiness::NotReady(_))]
            ));

            // Reload switching resolver to B must wake immediately and bypass the
            // 10-minute NOT_READY_AGAIN cooldown.
            let dns_b = DnsSettings {
                zone: "acme.example.test".into(),
                ns: "ns.example.test".into(),
                wildcard: Vec::new(),
                resolver: Some(addr_b),
            };
            manager.configure(settings, vec!["*.example.test".into()], Some(dns_b));
            for _ in 0..100 {
                if manager.dns_readiness() == vec![("example.test".into(), Readiness::Ready)] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                manager.dns_readiness(),
                vec![("example.test".into(), Readiness::Ready)],
                "reloaded DnsSettings must immediately re-probe and become Ready"
            );

            probe.abort();
            server_a.abort();
            server_b.abort();
        });
    }
}
