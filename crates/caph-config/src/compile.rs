//! Caphfile AST into a [`Config`]: site addresses and the per-port host
//! tables. Global options are compiled in `global.rs`, site directives in
//! `directives.rs`.

use std::collections::HashMap;

use crate::{
    ConfigError, Pos, directives,
    global::compile_global,
    lexer::Token,
    matcher::{PathMatcher, Template},
    model::{
        Config, Global, Handler, HeaderAction, HeaderOp, HostTable, Listener, Route, Site, SiteTls,
    },
    parse::{Directive, Document},
    suggest, values,
};

pub fn compile(document: Document) -> Result<Config, ConfigError> {
    let global = compile_global(&document.global)?;
    let mut sites = Vec::with_capacity(document.sites.len());
    // The first automatic name, to point at when validation cannot work.
    let mut managed: Option<(String, Pos)> = None;
    let mut listeners: Vec<Listener> = Vec::new();
    // Tracks the first site declaring `tls ... fallback` on each TLS port.
    let mut fallback_by_port: HashMap<u16, (usize, String)> = HashMap::new();
    let mut warnings = Vec::new();
    for block in &document.sites {
        let index = sites.len();
        let mut site = directives::compile_site(block)?;
        warn_shadowed_routes(&site, &mut warnings);
        warn_shadowed_rate_limits(&site, &mut warnings);
        let mut plain = false;
        for token in &block.addresses {
            let address = parse_address(token, &global)?;
            plain |= !address.tls;
            if let HostPattern::Exact(host) = &address.host
                && host.parse::<std::net::Ipv4Addr>().is_ok()
            {
                // rpxy #502: every listener binds all interfaces.
                warnings.push(
                    ConfigError::at(
                        &token.pos,
                        format!(
                            "`{}` accepts connections on every interface, not only {host}: the address picks the site by its Host header",
                            token.text
                        ),
                    )
                    .with_hint(format!(
                        "firewall port {} if it must stay private; binding one address is not supported yet",
                        address.port
                    )),
                );
            }
            if address.tls {
                let name = match &address.host {
                    HostPattern::Exact(host)
                        if host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<std::net::IpAddr>()
                            .is_ok() =>
                    {
                        // RFC 6066 section 3: clients send no SNI for an IP
                        // address. Without a manual `tls ... fallback`
                        // certificate, every handshake would fail.
                        if !matches!(site.tls, Some(SiteTls::Files { fallback: true, .. })) {
                            return Err(ConfigError::at(
                                &token.pos,
                                format!("HTTPS on the IP address `{host}` cannot work without `tls <cert> <key> fallback`: clients send no server name for IP addresses"),
                            )
                            .with_hint("add `fallback` to your `tls` directive, use a host name, or serve it over http://"));
                        }
                        host.clone()
                    }
                    HostPattern::Exact(host) => host.clone(),
                    HostPattern::Wildcard(suffix) => format!("*{suffix}"),
                    HostPattern::Any => {
                        return Err(ConfigError::at(
                            &token.pos,
                            "an HTTPS site needs a host name, like example.com",
                        ));
                    }
                };
                if site.tls.is_none() {
                    crate::acme::check_managed_name(&name, token, global.acme.dns.as_ref())?;
                    // Wildcards validate over DNS only; the rest may need port 80.
                    if !name.starts_with('*') {
                        managed.get_or_insert_with(|| (name.clone(), token.pos.clone()));
                    }
                }
                site.tls_names.push(name);
            }
            let listener = match listeners.iter().position(|l| l.port == address.port) {
                Some(i) => &mut listeners[i],
                None => {
                    listeners.push(Listener {
                        port: address.port,
                        tls: address.tls,
                        hosts: HostTable::default(),
                    });
                    listeners.last_mut().expect("just pushed")
                }
            };
            if listener.tls != address.tls {
                return Err(ConfigError::at(
                    &token.pos,
                    format!("port {} is used both with and without TLS", address.port),
                ));
            }
            if address.tls && matches!(site.tls, Some(SiteTls::Files { fallback: true, .. })) {
                match fallback_by_port.get(&address.port) {
                    Some((existing_idx, existing_name)) if *existing_idx != index => {
                        return Err(ConfigError::at(
                            &token.pos,
                            format!(
                                "port {} already has a fallback TLS certificate (from site `{existing_name}`)",
                                address.port
                            ),
                        )
                        .with_hint("mark at most one site per TLS port with `tls ... fallback`"));
                    }
                    None => {
                        fallback_by_port.insert(address.port, (index, site.name.clone()));
                    }
                    Some(_) => {}
                }
            }
            let taken = match address.host {
                HostPattern::Any => listener.hosts.any.replace(index).is_some(),
                HostPattern::Exact(host) => listener.hosts.exact.insert(host, index).is_some(),
                HostPattern::Wildcard(suffix) => {
                    let taken = listener.hosts.wildcard.iter().any(|(s, _)| *s == suffix);
                    listener.hosts.wildcard.push((suffix, index));
                    taken
                }
            };
            if taken {
                return Err(ConfigError::at(
                    &token.pos,
                    format!("`{}` is defined by more than one site", token.text),
                ));
            }
        }
        match (&site.tls, site.tls_names.is_empty()) {
            (None, false) => site.tls = Some(SiteTls::Managed),
            (Some(_), true) => {
                return Err(ConfigError::at(
                    &block.addresses[0].pos,
                    "`tls` only applies to HTTPS sites",
                )
                .with_hint("remove http:// or the port that makes this site plain HTTP"));
            }
            _ => {}
        }
        if !plain {
            default_hsts(&mut site);
        }
        sites.push(site);
    }
    if let Some((name, pos)) = managed {
        check_http_validation(&global, &listeners, &name, &pos, &mut warnings)?;
    }
    add_https_redirects(&global, &mut sites, &mut listeners);
    listeners.sort_by_key(|l| l.port);
    Ok(Config {
        global,
        sites,
        listeners,
        warnings,
        sources: document.sources,
    })
}

/// A route after one that handles every path it would match, with no
/// rewrite in between to change the path, can never run (rpxy #355).
/// The `Strict-Transport-Security` an HTTPS site sends unless it says
/// otherwise: a year, the site's own names only (`includeSubDomains` and
/// `preload` commit other names, so they stay explicit).
const HSTS: &str = "max-age=31536000";

/// Every HTTPS site tells browsers to come back over HTTPS (RFC 6797), so a
/// typed `http://` link is not a first, interceptable plain request. Only for
/// sites with HTTPS addresses alone: the field must never go out over plain
/// HTTP (section 7.2). It is a `?` rule, so an upstream's own value wins, and
/// any rule the site writes for the field, or `hsts off`, replaces it.
/// Browsers ignore it for IP addresses (section 8.1.1), and `localhost` is
/// left alone so a local certificate cannot pin a developer's browser.
fn default_hsts(site: &mut Site) {
    let local = |name: &String| name == "localhost" || name.ends_with(".localhost");
    if site.tls.is_none()
        || !site.hsts
        || site.tls_names.iter().any(local)
        || site
            .response_headers
            .iter()
            .any(|op| op.name.eq_ignore_ascii_case("strict-transport-security"))
    {
        return;
    }
    site.response_headers.push(HeaderOp {
        action: HeaderAction::Default,
        name: "Strict-Transport-Security".into(),
        value: Template::literal(HSTS),
    });
}

fn warn_shadowed_routes(site: &Site, warnings: &mut Vec<ConfigError>) {
    for (later, route) in site.routes.iter().enumerate() {
        let earlier = site.routes[..later]
            .iter()
            .rev()
            .take_while(|r| !matches!(r.handler, Handler::Rewrite { .. }))
            .find(|r| r.paths.covers(&route.paths));
        if let Some(earlier) = earlier {
            warnings.push(
                ConfigError::at(
                    &route.pos,
                    format!(
                        "this route never runs: the one at line {} handles every path it matches first",
                        earlier.pos.line
                    ),
                )
                .with_hint("routes are tried in file order; move the more specific one up"),
            );
        }
    }
}

fn warn_shadowed_rate_limits(site: &Site, warnings: &mut Vec<ConfigError>) {
    for (later, rule) in site.rate_limits.iter().enumerate() {
        if let Some(earlier) = site.rate_limits[..later]
            .iter()
            .rev()
            .find(|r| r.paths.covers(&rule.paths))
        {
            warnings.push(
                ConfigError::at(
                    &rule.pos,
                    format!(
                        "this `rateLimit` rule never applies: the one at line {} already matches every path it covers",
                        earlier.pos.line
                    ),
                )
                .with_hint("rateLimit rules are tried in file order; move the more specific one up"),
            );
        }
    }
}

/// Automatic certificates are validated over plain HTTP (HTTP-01, RFC 8555
/// section 8.3), which the CA always sends to port 80. A TLS site on the
/// HTTP port makes that impossible; another HTTP port only works behind a
/// port mapping, so it is worth a warning.
fn check_http_validation(
    global: &Global,
    listeners: &[Listener],
    name: &str,
    pos: &Pos,
    warnings: &mut Vec<ConfigError>,
) -> Result<(), ConfigError> {
    let port = global.http_port;
    if listeners.iter().any(|l| l.port == port && l.tls) {
        return Err(ConfigError::at(
            pos,
            format!(
                "`{name}` needs an automatic certificate, validated over plain HTTP on port {port}, but a TLS site uses that port"
            ),
        )
        .with_hint(format!(
            "move the TLS site off port {port}, or give the automatic names `tls cert.pem key.pem`"
        )));
    }
    if port != 80 {
        warnings.push(
            ConfigError::at(
                pos,
                format!(
                    "certificate authorities validate `{name}` on port 80, but plain HTTP listens on port {port}"
                ),
            )
            .with_hint(format!("forward port 80 to port {port}, or set http_port 80")),
        );
    }
    Ok(())
}

/// Like Caddy: every HTTPS host also answers plain HTTP with a 308 to its
/// HTTPS URL, unless the Caphfile gives that host its own `http://` site.
/// The HTTP listener is also where ACME HTTP-01 challenges will arrive.
fn add_https_redirects(global: &Global, sites: &mut Vec<Site>, listeners: &mut Vec<Listener>) {
    if listeners
        .iter()
        .any(|l| l.port == global.http_port && l.tls)
    {
        return; // the HTTP port was deliberately given to TLS
    }
    let tls_hosts: Vec<(u16, Vec<String>, Vec<String>)> = listeners
        .iter()
        .filter(|l| l.tls)
        .map(|l| {
            let exact = l.hosts.exact.keys().cloned().collect();
            let wildcard = l.hosts.wildcard.iter().map(|(s, _)| s.clone()).collect();
            (l.port, exact, wildcard)
        })
        .collect();
    for (port, exact, wildcard) in tls_hosts {
        let target = if port == 443 {
            "https://{host}{uri}".to_owned()
        } else {
            format!("https://{{host}}:{port}{{uri}}")
        };
        let redirect = sites.len();
        sites.push(Site {
            name: format!("https redirect to port {port}"),
            routes: vec![Route {
                paths: PathMatcher::any(),
                handler: Handler::Redirect {
                    to: Template::parse(&target, &Pos::default()).expect("static template"),
                    status: 308,
                },
                pos: Pos::default(),
            }],
            rate_limits: Vec::new(),
            response_headers: Vec::new(),
            tls: None,
            tls_names: Vec::new(),
            encode: None,
            cache: None,
            hsts: false,
        });
        let http = match listeners.iter().position(|l| l.port == global.http_port) {
            Some(i) => &mut listeners[i],
            None => {
                listeners.push(Listener {
                    port: global.http_port,
                    tls: false,
                    hosts: HostTable::default(),
                });
                listeners.last_mut().expect("just pushed")
            }
        };
        for host in exact {
            http.hosts.exact.entry(host).or_insert(redirect);
        }
        for suffix in wildcard {
            if !http.hosts.wildcard.iter().any(|(s, _)| *s == suffix) {
                http.hosts.wildcard.push((suffix, redirect));
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HostPattern {
    Any,
    Exact(String),
    /// `*.example.com`, stored as `.example.com`.
    Wildcard(String),
}

#[derive(Debug, PartialEq, Eq)]
struct Address {
    host: HostPattern,
    port: u16,
    tls: bool,
}

/// `example.com`, `*.example.com`, `http://example.com`, `https://x:8443`,
/// `:8080`. Without a scheme a named site gets automatic HTTPS; a bare
/// `:port` site is plain HTTP.
fn parse_address(token: &Token, global: &Global) -> Result<Address, ConfigError> {
    let text = token.text.as_str();
    let (scheme, rest) = match text.split_once("://") {
        Some(("http", rest)) => (Some(false), rest),
        Some(("https", rest)) => (Some(true), rest),
        Some((other, _)) => {
            return Err(ConfigError::at(
                &token.pos,
                format!("unsupported scheme `{other}` in site address"),
            ));
        }
        None => (None, text),
    };
    if rest.contains('/') {
        return Err(ConfigError::at(&token.pos, "a site address has no path")
            .with_hint("match paths inside the site block instead"));
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host,
            Some(values::port(&Token {
                text: port.to_owned(),
                ..token.clone()
            })?),
        ),
        _ => (rest, None),
    };
    let host = if host.is_empty() {
        HostPattern::Any
    } else if let Some(suffix) = host.strip_prefix("*.") {
        HostPattern::Wildcard(format!(".{}", values::host_name(suffix, token)?))
    } else if host.contains('*') {
        return Err(ConfigError::at(
            &token.pos,
            "a wildcard must be the whole first label, like *.example.com",
        ));
    } else {
        HostPattern::Exact(values::host_name(host, token)?)
    };
    let tls = match (scheme, port, &host) {
        (Some(tls), _, _) => tls,
        (None, _, HostPattern::Any) => false,
        (None, Some(port), _) => port != global.http_port,
        (None, None, _) => true,
    };
    let port = port.unwrap_or(if tls {
        global.https_port
    } else {
        global.http_port
    });
    Ok(Address { host, port, tls })
}

pub(crate) fn one_arg(d: &Directive) -> Result<&Token, ConfigError> {
    match d.args.as_slice() {
        [arg] => Ok(arg),
        [] => Err(ConfigError::at(
            &d.name.pos,
            format!("`{}` needs a value", d.name.text),
        )),
        [_, extra, ..] => Err(ConfigError::at(
            &extra.pos,
            format!("`{}` takes one value", d.name.text),
        )),
    }
}

pub(crate) fn block(d: &Directive) -> Result<&[Directive], ConfigError> {
    d.block.as_deref().ok_or_else(|| {
        ConfigError::at(
            &d.name.pos,
            format!("`{}` needs a {{ block }}", d.name.text),
        )
    })
}

pub(crate) fn unknown(name: &Token, what: &str, known: &[&str]) -> ConfigError {
    let err = ConfigError::at(&name.pos, format!("unknown {what} `{}`", name.text));
    match suggest::closest(&name.text, known) {
        Some(best) => err.with_hint(format!("did you mean `{best}`?")),
        None => err.with_hint(format!("expected one of: {}", known.join(", "))),
    }
}

#[cfg(test)]
mod tests;
