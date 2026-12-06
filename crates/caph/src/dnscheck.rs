//! `caph check`'s DNS section. With `acme_dns`: each link of the DNS-01
//! chain (RFC 8555 section 8.4) as ✓ or ✗ with the instruction that fixes it
//! and the DNS host where it goes (the zone's SOA MNAME, RFC 1035 section
//! 3.3.13), and whether CAA (RFC 8659) lets the CA issue each wildcard. The
//! links are the ones the running server's readiness probe checks
//! (`caph_acme::dns01`), so `check`, the log and `status` give the same
//! advice. Without `acme_dns`: how to turn it on.
//!
//! Advisory only: the lookups run at once within about five seconds, a link
//! not answered in time shows `?`, and nothing here changes the exit code.
//! `--offline` skips it (the systemd unit does, so boot never waits on DNS).

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use caph_acme::{
    DnsSettings, Storage,
    caa::{self, Caa},
    dns01::{self, Link},
};
use caph_config::{Config, SiteTls};
use caph_dns::{
    resolve::{Outcome, Resolver},
    wire::{self, Data, Name},
};
use tokio::time::Instant;

const BUDGET: Duration = Duration::from_secs(5);

/// The lines to print, empty when no name has an automatic certificate.
pub fn report(config: &Config) -> Vec<String> {
    let names: Vec<String> = config
        .sites
        .iter()
        .filter(|site| site.tls == Some(SiteTls::Managed))
        .flat_map(|site| site.tls_names.iter().cloned())
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return vec![format!("DNS validation: not checked ({e})")],
    };
    runtime.block_on(async {
        let deadline = Instant::now() + BUDGET;
        let resolver = match config.global.acme.dns.as_ref().and_then(|d| d.resolver) {
            Some(address) => Resolver::new(vec![address]),
            None => match Resolver::system() {
                Ok(resolver) => resolver,
                Err(e) => return vec![format!("DNS validation: not checked (no resolver: {e:?})")],
            },
        };
        let resolver = Arc::new(resolver);
        match &config.global.acme.dns {
            Some(dns) => {
                let dns = DnsSettings {
                    zone: dns.zone.clone(),
                    ns: dns.ns.clone(),
                    wildcard: dns.wildcard.clone(),
                    resolver: dns.resolver,
                };
                render(&gather(config, names, dns, resolver, deadline).await)
            }
            None => render_off(&gather_off(names, resolver, deadline).await),
        }
    })
}

/// A zone's DNS host, where its records are edited.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Host {
    apex: String,
    server: String,
}

#[derive(Debug)]
struct Found {
    dns: DnsSettings,
    delegation: Link<IpAddr>,
    /// Whether the name server answers for the zone (after a delegation).
    answers: Option<Link>,
    /// Where the zone's NS record goes: its parent's host.
    parent_host: Option<Host>,
    /// Where the name server's A record should point.
    address: Option<Address>,
    bases: Vec<BaseFound>,
    /// Why CAA could not be checked at all.
    caa_unchecked: Option<String>,
}

#[derive(Debug)]
struct BaseFound {
    base: String,
    signpost: Link,
    host: Option<Host>,
    /// `Ok` when CAA permits the certificate(s) ordered for this base.
    caa: Link,
    /// A `*.base` site waits for this base.
    wildcard_site: bool,
    /// Whether `Units::plan` orders a wildcard certificate (`*.base`) for this base.
    needs_wildcard: bool,
}

async fn gather(
    config: &Config,
    names: Vec<String>,
    dns: DnsSettings,
    resolver: Arc<Resolver>,
    deadline: Instant,
) -> Found {
    let bases: Vec<String> = caph_acme::dns_bases(&names, &dns.wildcard)
        .into_iter()
        .collect();
    let wildcard_bases = caph_acme::dns_wildcard_bases(&names, &dns.wildcard);
    let ca = tokio::spawn(ca_identities(config.global.acme.clone()));
    let zone = {
        let (resolver, dns, first) = (Arc::clone(&resolver), dns.clone(), bases.first().cloned());
        tokio::spawn(async move {
            let delegation = dns01::delegation(&resolver, &dns).await;
            let answers = match (&delegation, first) {
                (Link::Ok(ip), Some(base)) => Some(
                    dns01::name_server(&resolver, &dns, &base, SocketAddr::new(*ip, 53), &[]).await,
                ),
                _ => None,
            };
            (delegation, answers)
        })
    };
    let parent_host = {
        let (resolver, zone) = (Arc::clone(&resolver), dns.zone.clone());
        tokio::spawn(async move {
            match zone.split_once('.') {
                Some((_, parent)) => host(&resolver, parent).await,
                None => None,
            }
        })
    };
    let address = tokio::spawn(address(Arc::clone(&resolver), names.clone()));
    let tasks: Vec<_> = bases
        .iter()
        .map(|base| {
            let (resolver, dns, base) = (Arc::clone(&resolver), dns.clone(), base.clone());
            tokio::spawn(async move {
                let signpost = dns01::signpost(&resolver, &dns, &base).await;
                let host = host(&resolver, &base).await;
                let caa = relevant_caa(&resolver, &base).await;
                (signpost, host, caa)
            })
        })
        .collect();

    // Resolvers answer the zone's NS query from the delegated server itself,
    // so a silent name server shows up here as a timeout.
    let (delegation, answers) = within(deadline, zone).await.unwrap_or_else(|| {
        let why = format!(
            "no answer within {BUDGET:?}: resolvers may not reach {}; is Caph running there with this `dnsValidation`, and port 53 (UDP and TCP) open?",
            dns.ns
        );
        (Link::Unknown(why), None)
    });
    let (identities, account, caa_unchecked) = match within(deadline, ca).await {
        Some(Ok((identities, _))) if identities.is_empty() => (
            identities,
            Ok(None),
            Some("the CA names no CAA identity".into()),
        ),
        Some(Ok((identities, account))) => (identities, account, None),
        Some(Err(e)) => (
            Vec::new(),
            Ok(None),
            Some(format!("cannot reach the CA: {e}")),
        ),
        None => (
            Vec::new(),
            Ok(None),
            Some(format!("the CA did not answer within {BUDGET:?}")),
        ),
    };
    let mut found = Vec::new();
    for (base, task) in bases.into_iter().zip(tasks) {
        let wildcard_site = names.iter().any(|n| n.strip_prefix("*.") == Some(&base));
        let needs_wildcard = wildcard_bases.contains(&base);
        let Some((signpost, host, rrset)) = within(deadline, task).await else {
            found.push(BaseFound {
                base,
                signpost: Link::Unknown(format!("no answer within {BUDGET:?}")),
                host: None,
                caa: Link::Ok(()),
                wildcard_site,
                needs_wildcard,
            });
            continue;
        };
        let caa = match (&caa_unchecked, rrset) {
            (Some(_), _) => Link::Ok(()),
            (None, Err(e)) => Link::Unknown(e),
            (None, Ok((owner, records))) => match &account {
                Err(e)
                    if records.iter().any(|r| {
                        r.value
                            .windows(10)
                            .any(|w| w.eq_ignore_ascii_case(b"accounturi"))
                    }) =>
                {
                    Link::Unknown(format!("CAA at {owner} names an account, and {e}"))
                }
                account => {
                    let account = account.as_ref().ok().and_then(|a| a.as_deref());
                    let managed = names.contains(&base);
                    check_base_caa(
                        &records,
                        &identities,
                        needs_wildcard,
                        managed,
                        account,
                        &owner,
                    )
                }
            },
        };
        found.push(BaseFound {
            base,
            signpost,
            host,
            caa,
            wildcard_site,
            needs_wildcard,
        });
    }
    Found {
        dns,
        delegation,
        answers,
        parent_host: within(deadline, parent_host).await.flatten(),
        address: within(deadline, address).await.flatten(),
        bases: found,
        caa_unchecked,
    }
}

/// Checks CAA for the identifiers `Units::plan` will actually request for a base:
/// wildcard (`*.base`) only when a wildcard unit exists, plus exact `base` when
/// it is itself a managed site.
fn check_base_caa(
    records: &[Caa],
    identities: &[String],
    needs_wildcard: bool,
    managed: bool,
    account: Option<&str>,
    owner: &str,
) -> Link {
    let wildcard = if needs_wildcard {
        caa::permits(records, identities, true, account, "dns-01")
    } else {
        Ok(())
    };
    let exact = wildcard.and_then(|()| {
        if managed {
            caa::permits(records, identities, false, account, "dns-01")
        } else {
            Ok(())
        }
    });
    match exact {
        Ok(()) => Link::Ok(()),
        Err(why) => Link::Broken(format!("{why} at {owner}")),
    }
}

/// The CA's CAA identities (its directory's `caaIdentities`) and our
/// account there, if one is stored (`Err` when the storage is unreadable).
async fn ca_identities(
    acme: caph_config::Acme,
) -> Result<(Vec<String>, Result<Option<String>, String>), String> {
    let http = caph_acme::manager::ca_client(acme.ca_root.as_deref())?;
    let directory = caph_acme::protocol::Directory::fetch(&http, &acme.directory)
        .await
        .map_err(|e| e.to_string())?;
    let storage = Storage::new(acme.storage.unwrap_or_else(Storage::default_root));
    let account = storage
        .load_account_url(&acme.directory)
        .map_err(|e| format!("the account cannot be read ({e})"));
    Ok((directory.caa_identities, account))
}

/// Awaits a spawned lookup until `deadline`; `None` if it ran out (the task
/// is abandoned with the runtime) or panicked.
async fn within<T>(deadline: Instant, task: tokio::task::JoinHandle<T>) -> Option<T> {
    tokio::time::timeout_at(deadline, task).await.ok()?.ok()
}

/// The DNS host of the zone holding `name`: the SOA found climbing from it.
async fn host(resolver: &Resolver, name: &str) -> Option<Host> {
    let mut name = Name::parse(name).ok()?;
    while !name.0.is_empty() {
        if let Ok(Outcome::Records(records)) = resolver.lookup(&name, wire::SOA, None).await
            && let Some((apex, mname)) = records.iter().find_map(|r| match &r.data {
                Data::Soa { mname, .. } if r.kind == wire::SOA => Some((&r.name, mname)),
                _ => None,
            })
        {
            return Some(Host {
                apex: apex.to_string(),
                server: mname.to_string(),
            });
        }
        name.0.remove(0);
    }
    None
}

/// RFC 8659 section 3: the CAA RRset of the closest name, climbing from
/// `base` (for `*.base`), and where it was found.
async fn relevant_caa(resolver: &Resolver, base: &str) -> Result<(String, Vec<Caa>), String> {
    let mut name = Name::parse(base).map_err(|_| format!("`{base}` is not a valid name"))?;
    while !name.0.is_empty() {
        match resolver.lookup_following(&name, wire::CAA).await {
            Ok(Outcome::Records(records)) => {
                let caa: Vec<Caa> = records
                    .into_iter()
                    .filter_map(|r| match r.data {
                        Data::Caa { flags, tag, value } if r.kind == wire::CAA => {
                            Some(Caa { flags, tag, value })
                        }
                        _ => None,
                    })
                    .collect();
                if !caa.is_empty() {
                    return Ok((name.to_string(), caa));
                }
            }
            Ok(Outcome::NoData | Outcome::NxDomain) => {}
            // The CA refuses to issue when CAA cannot be looked up.
            Ok(other) => return Err(format!("CAA lookup of {name}: {other:?}")),
            Err(e) => return Err(format!("CAA lookup of {name} failed: {e:?}")),
        }
        name.0.remove(0);
    }
    Ok((String::new(), Vec::new()))
}

/// Where the name server's A record should point.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Address {
    /// This machine's public IPv4 address.
    Own(IpAddr),
    /// Not known here (behind NAT); a managed name's current address.
    Named(String, IpAddr),
}

/// This machine's public IPv4 address, when it has one: the source the
/// kernel picks toward the internet. Connecting a UDP socket sends nothing,
/// and 192.0.2.1 (RFC 5737) is never contacted. Behind NAT the source is
/// private, so a managed name's current address is offered instead, named,
/// since before a cutover it points elsewhere.
async fn address(resolver: Arc<Resolver>, names: Vec<String>) -> Option<Address> {
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0")
        && socket.connect("192.0.2.1:53").is_ok()
        && let Ok(local) = socket.local_addr()
        && let IpAddr::V4(ip) = local.ip()
        && public(ip)
    {
        return Some(Address::Own(local.ip()));
    }
    for name in names.iter().filter(|n| !n.starts_with("*.")) {
        let Ok(parsed) = Name::parse(name) else {
            continue;
        };
        if let Ok(Outcome::Records(records)) = resolver.lookup_following(&parsed, wire::A).await
            && let Some(ip) = records.iter().find_map(|r| match r.data {
                Data::A(ip) => Some(IpAddr::V4(ip)),
                _ => None,
            })
        {
            return Some(Address::Named(name.clone(), ip));
        }
    }
    None
}

/// Globally routable: not private, shared (RFC 6598), loopback, link-local,
/// documentation or unspecified.
fn public(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || (a == 100 && (64..128).contains(&b)))
}

/// The A record for `host`, and where its address comes from.
fn a_record(host: &str, address: &Option<Address>) -> String {
    match address {
        Some(Address::Own(ip)) => format!("`{host} A {ip}` (this server)"),
        Some(Address::Named(name, ip)) => format!(
            "`{host} A <this server's IPv4>` ({name} points to {ip} now; use that if Caph serves it there)"
        ),
        None => format!("`{host} A <this server's IPv4>`"),
    }
}

fn at(host: &Option<Host>) -> String {
    match host {
        Some(host) => format!("at {}'s DNS host ({})", host.apex, host.server),
        None => "at the domain's DNS host".into(),
    }
}

fn render(found: &Found) -> Vec<String> {
    let dns = &found.dns;
    let mut lines = vec![format!(
        "DNS validation through {} (name server {}):",
        dns.zone, dns.ns
    )];
    match (&found.delegation, &found.answers) {
        (Link::Ok(ip), Some(Link::Ok(()))) => lines.push(format!(
            "  ✓ {} is delegated to {} ({ip}), which answers",
            dns.zone, dns.ns
        )),
        (Link::Ok(ip), None) => lines.push(format!(
            "  ✓ {} is delegated to {} ({ip})",
            dns.zone, dns.ns
        )),
        (Link::Ok(_), Some(Link::Broken(why))) => lines.push(format!("  ✗ {why}")),
        (Link::Ok(_), Some(Link::Unknown(why))) => {
            lines.push(format!("  ? {}: {why}", dns.ns));
        }
        (Link::Broken(why), _) => {
            lines.push(format!("  ✗ {why}"));
            lines.push(format!(
                "      {}; the A record: {}",
                at(&found.parent_host),
                a_record(&dns.ns, &found.address)
            ));
        }
        (Link::Unknown(why), _) => lines.push(format!("  ? {}: {why}", dns.zone)),
    }
    for base in &found.bases {
        let name = &base.base;
        match &base.signpost {
            Link::Ok(()) => lines.push(format!(
                "  ✓ {name}: _acme-challenge.{name} CNAME {name}.{}.",
                dns.zone
            )),
            Link::Broken(why) => {
                lines.push(format!("  ✗ {name}: {why}"));
                let waiting = if base.wildcard_site {
                    format!("its names use HTTP validation and *.{name} waits")
                } else {
                    "its names use HTTP validation".into()
                };
                lines.push(format!("      {}; until then {waiting}", at(&base.host)));
            }
            Link::Unknown(why) => lines.push(format!("  ? {name}: {why}")),
        }
        match &base.caa {
            Link::Ok(()) => {}
            Link::Broken(why) => {
                let target = if base.needs_wildcard {
                    format!("*.{name}")
                } else {
                    name.clone()
                };
                lines.push(format!(
                    "  ✗ {name}: {why}, so the certificate for {target} cannot be issued"
                ));
            }
            Link::Unknown(why) => lines.push(format!("  ? {name}: {why}")),
        }
    }
    if let Some(why) = &found.caa_unchecked {
        lines.push(format!("  ? CAA not checked: {why}"));
    }
    lines
}

#[derive(Debug)]
struct FoundOff {
    /// The suggested zone's parent domain.
    domain: String,
    host: Option<Host>,
    address: Option<Address>,
}

async fn gather_off(names: Vec<String>, resolver: Arc<Resolver>, deadline: Instant) -> FoundOff {
    // The broadest base: the one with the fewest labels.
    let domain = caph_acme::dns_bases(&names, &[])
        .into_iter()
        .min_by_key(|b| (b.split('.').count(), b.clone()))
        .unwrap_or_default();
    let host = {
        let (resolver, domain) = (Arc::clone(&resolver), domain.clone());
        tokio::spawn(async move { host(&resolver, &domain).await })
    };
    let address = tokio::spawn(address(resolver, names));
    FoundOff {
        host: within(deadline, host).await.flatten(),
        address: within(deadline, address).await.flatten(),
        domain,
    }
}

fn render_off(found: &FoundOff) -> Vec<String> {
    let domain = &found.domain;
    vec![
        "DNS validation: off. The CA checks each name over HTTP on port 80, and wildcard sites need DNS validation."
            .into(),
        format!(
            "  to turn it on, add `dnsValidation acme.{domain}` to the global options and, {}:",
            at(&found.host)
        ),
        format!(
            "      `acme.{domain} NS acme-ns.{domain}.` and {}",
            a_record(&format!("acme-ns.{domain}"), &found.address)
        ),
        "  then `caph check` lists the _acme-challenge record each domain needs".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns() -> DnsSettings {
        DnsSettings {
            zone: "acme.example.org".into(),
            ns: "acme-ns.example.org".into(),
            wildcard: Vec::new(),
            resolver: None,
        }
    }

    fn dns_host() -> Option<Host> {
        Some(Host {
            apex: "example.com".into(),
            server: "ns1.dns-host.example".into(),
        })
    }

    #[test]
    fn a_working_chain_and_a_missing_signpost_with_where_to_add_it() {
        let found = Found {
            dns: dns(),
            delegation: Link::Ok("93.184.216.34".parse().unwrap()),
            answers: Some(Link::Ok(())),
            parent_host: None,
            address: None,
            bases: vec![
                BaseFound {
                    base: "example.com".into(),
                    signpost: Link::Broken(
                        "add the DNS record `_acme-challenge.example.com CNAME example.com.acme.example.org.`"
                            .into(),
                    ),
                    host: dns_host(),
                    caa: Link::Broken("CAA allows only issuewild \"sectigo.com\" (the CA is letsencrypt.org) at example.com".into()),
                    wildcard_site: true,
                    needs_wildcard: true,
                },
                BaseFound {
                    base: "soak.example.org".into(),
                    signpost: Link::Ok(()),
                    host: None,
                    caa: Link::Ok(()),
                    wildcard_site: false,
                    needs_wildcard: false,
                },
            ],
            caa_unchecked: None,
        };
        assert_eq!(
            render(&found),
            [
                "DNS validation through acme.example.org (name server acme-ns.example.org):",
                "  ✓ acme.example.org is delegated to acme-ns.example.org (93.184.216.34), which answers",
                "  ✗ example.com: add the DNS record `_acme-challenge.example.com CNAME example.com.acme.example.org.`",
                "      at example.com's DNS host (ns1.dns-host.example); until then its names use HTTP validation and *.example.com waits",
                "  ✗ example.com: CAA allows only issuewild \"sectigo.com\" (the CA is letsencrypt.org) at example.com, so the certificate for *.example.com cannot be issued",
                "  ✓ soak.example.org: _acme-challenge.soak.example.org CNAME soak.example.org.acme.example.org.",
            ]
        );
    }

    #[test]
    fn a_missing_delegation_names_both_records_and_the_address() {
        let found = Found {
            dns: dns(),
            delegation: Link::Broken("the zone acme.example.org is not delegated".into()),
            answers: None,
            parent_host: Some(Host {
                apex: "example.org".into(),
                server: "ns1.registrar.example".into(),
            }),
            address: Some(Address::Own("93.184.216.34".parse().unwrap())),
            bases: Vec::new(),
            caa_unchecked: Some("cannot reach the CA: timed out".into()),
        };
        assert_eq!(
            render(&found)[1..],
            [
                "  ✗ the zone acme.example.org is not delegated",
                "      at example.org's DNS host (ns1.registrar.example); the A record: `acme-ns.example.org A 93.184.216.34` (this server)",
                "  ? CAA not checked: cannot reach the CA: timed out",
            ]
        );
    }

    #[test]
    fn without_acme_dns_it_says_how_to_turn_it_on() {
        let lines = render_off(&FoundOff {
            domain: "example.com".into(),
            host: dns_host(),
            address: Some(Address::Named(
                "example.com".into(),
                "93.184.216.35".parse().unwrap(),
            )),
        });
        assert!(
            lines[1].contains("`dnsValidation acme.example.com`"),
            "{lines:?}"
        );
        assert!(lines[1].contains("at example.com's DNS host (ns1.dns-host.example)"));
        assert_eq!(
            lines[2],
            "      `acme.example.com NS acme-ns.example.com.` and `acme-ns.example.com A <this server's IPv4>` (example.com points to 93.184.216.35 now; use that if Caph serves it there)"
        );
        assert!(public("93.184.216.34".parse().unwrap()));
        for private in [
            "192.168.1.2",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
        ] {
            assert!(!public(private.parse().unwrap()), "{private}");
        }
    }

    #[test]
    fn lone_exact_site_is_not_rejected_by_issuewild_forbid() {
        let records = vec![
            Caa {
                flags: 0,
                tag: "issue".into(),
                value: b"letsencrypt.org".to_vec(),
            },
            Caa {
                flags: 0,
                tag: "issuewild".into(),
                value: b";".to_vec(),
            },
        ];
        let ids = vec!["letsencrypt.org".into()];
        let lone = vec!["solo.test".into()];
        let wild_bases = caph_acme::dns_wildcard_bases(&lone, &[]);
        assert!(!wild_bases.contains("solo.test"));
        assert_eq!(
            check_base_caa(&records, &ids, false, true, None, "solo.test"),
            Link::Ok(())
        );
        // When a wildcard unit actually exists (e.g. *.solo.test or a child),
        // issuewild ";" must still be flagged as broken.
        let with_child = vec!["solo.test".into(), "app.solo.test".into()];
        assert!(caph_acme::dns_wildcard_bases(&with_child, &[]).contains("solo.test"));
        assert!(matches!(
            check_base_caa(&records, &ids, true, true, None, "solo.test"),
            Link::Broken(_)
        ));
    }
}
