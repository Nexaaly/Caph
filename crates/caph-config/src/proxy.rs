//! The `proxy` directive: upstreams and the options that govern talking to
//! them (balancing, retries, timeouts, header rules, active health checks,
//! TLS to the upstream).

use std::path::PathBuf;

use crate::{
    ConfigError,
    compile::{block, one_arg, unknown},
    directives::{HeaderDirection, header_op, matcher, split_paths},
    model::{
        Balance, Handler, HealthCheck, ProxySpec, ProxyTimeouts, Route, Transport, UpstreamTls,
    },
    names,
    parse::Directive,
    values,
};

const HEALTH_OPTIONS: &[&str] = &["interval", "timeout", "expect", "passes", "fails", "host"];
/// `proxy [paths...] upstream... [{ options }]`
pub(crate) fn proxy(d: &Directive) -> Result<Route, ConfigError> {
    let (paths, upstreams) = split_paths(&d.args);
    if upstreams.is_empty() {
        return Err(
            ConfigError::at(&d.name.pos, "`reverseProxy` needs at least one app address")
                .with_hint("like: reverseProxy localhost:3000"),
        );
    }
    let upstreams = crate::upstreams::parse(upstreams)?;
    let mut spec = ProxySpec {
        upstreams,
        balance: Balance::RoundRobin,
        retries: None,
        timeouts: ProxyTimeouts::default(),
        header_up: Vec::new(),
        header_down: Vec::new(),
        health: None,
    };
    for option in d.block.as_deref().unwrap_or_default() {
        match names::PROXY.resolve(&option.name.text) {
            "balance" => spec.balance = balance(option, spec.upstreams.len())?,
            "retry" => {
                let arg = one_arg(option)?;
                spec.retries =
                    Some(arg.text.parse().ok().filter(|&n| n <= 10).ok_or_else(|| {
                        ConfigError::at(&arg.pos, "retry takes a number from 0 to 10")
                    })?);
            }
            "timeout" => {
                for t in block(option)? {
                    let value = values::duration(one_arg(t)?)?;
                    match names::PROXY_TIMEOUTS.resolve(&t.name.text) {
                        "connect" => spec.timeouts.connect = value,
                        "response_header" => spec.timeouts.response_header = value,
                        "idle" => spec.timeouts.idle = value,
                        "keepalive" => spec.timeouts.keepalive = value,
                        _ => {
                            return Err(
                                names::PROXY_TIMEOUTS.unknown(&t.name, "reverse proxy timeout")
                            );
                        }
                    }
                }
            }
            "header_up" => {
                spec.header_up
                    .push(header_op(option, &option.args, HeaderDirection::Request)?)
            }
            "header_down" => {
                spec.header_down
                    .push(header_op(option, &option.args, HeaderDirection::Response)?)
            }
            "health" => spec.health = Some(Box::new(health(option)?)),
            "tls_server_name" => {
                let arg = one_arg(option)?;
                let name = values::host_name(&arg.text, arg)?;
                upstream_tls(&mut spec, option)?.server_name = Some(name);
            }
            "tls_ca" => {
                let arg = one_arg(option)?;
                upstream_tls(&mut spec, option)?.ca = Some(PathBuf::from(&arg.text));
            }
            "transport" => {
                let arg = one_arg(option)?;
                let transport = match arg.text.as_str() {
                    "http1" => Transport::Http1,
                    "http2" => Transport::Http2,
                    _ => {
                        return Err(ConfigError::at(
                            &arg.pos,
                            format!("unknown transport `{}`", arg.text),
                        )
                        .with_hint("http1 or http2"));
                    }
                };
                for upstream in &mut spec.upstreams {
                    upstream.transport = transport;
                }
            }
            _ => return Err(names::PROXY.unknown(&option.name, "reverse proxy option")),
        }
    }
    // One route speaks one HTTP version to all its upstreams, so a request
    // is built once whichever of them the balancer picks.
    if let Some(odd) = spec
        .upstreams
        .iter()
        .find(|u| u.transport != spec.upstreams[0].transport)
    {
        return Err(ConfigError::at(
            &d.name.pos,
            format!(
                "`{}` and `{}` speak different HTTP versions in one `reverseProxy`",
                spec.upstreams[0].label(),
                odd.label()
            ),
        )
        .with_hint(
            "use h2c:// or h2c+unix: for every cleartext upstream, or `transport http2` for all",
        ));
    }
    // Every HTTPS upstream of the route shares its TLS options.
    if let Some(tls) = spec.upstreams.iter().find_map(|u| u.tls.clone()) {
        for upstream in &mut spec.upstreams {
            if upstream.tls.is_some() {
                upstream.tls = Some(tls.clone());
            }
        }
    }
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Proxy(spec),
        pos: d.name.pos.clone(),
    })
}

/// `balance <policy> [args]`: `weighted` takes one weight per upstream,
/// `header` a field name.
fn balance(option: &Directive, upstreams: usize) -> Result<Balance, ConfigError> {
    let Some((name, args)) = option.args.split_first() else {
        return Err(
            ConfigError::at(&option.name.pos, "`loadBalance` needs a method")
                .with_hint("like: loadBalance leastBusy"),
        );
    };
    match names::BALANCE.resolve(&name.text) {
        "weighted" => {
            if args.len() != upstreams {
                return Err(ConfigError::at(
                    &name.pos,
                    format!(
                        "`balance weighted` needs one weight per upstream ({upstreams}), got {}",
                        args.len()
                    ),
                )
                .with_hint("use reverseProxy a:80, b:80 with loadBalance weighted 3 1"));
            }
            let weights = args
                .iter()
                .map(|w| {
                    w.text
                        .parse::<u32>()
                        .ok()
                        .filter(|w| (1..=1000).contains(w))
                        .ok_or_else(|| {
                            ConfigError::at(&w.pos, "a weight is a number from 1 to 1000")
                        })
                })
                .collect::<Result<_, _>>()?;
            Ok(Balance::Weighted(weights))
        }
        "header" => match args {
            [field] if values::is_token(&field.text) => {
                Ok(Balance::Header(field.text.to_ascii_lowercase()))
            }
            _ => Err(
                ConfigError::at(&name.pos, "`balance header` needs one field name")
                    .with_hint("like: loadBalance byHeader X-Tenant"),
            ),
        },
        other => {
            let policy = Balance::parse(other)
                .ok_or_else(|| names::BALANCE.unknown(name, "load balancing method"))?;
            if let Some(extra) = args.first() {
                return Err(ConfigError::at(
                    &extra.pos,
                    format!("`balance {other}` takes no arguments"),
                ));
            }
            Ok(policy)
        }
    }
}

/// `health /path [{ interval, timeout, expect, passes, fails, host }]`.
fn health(option: &Directive) -> Result<HealthCheck, ConfigError> {
    let path = one_arg(option)?;
    // Origin form only (RFC 9112 section 3.2.1), visible ASCII, no fragment:
    // it goes on the request line as written.
    if !path.text.starts_with('/') || !path.text.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
    {
        return Err(ConfigError::at(
            &path.pos,
            format!("invalid health check path `{}`", path.text),
        )
        .with_hint("like: healthCheck /health"));
    }
    let mut check = HealthCheck::new(path.text.clone());
    let count = |d: &Directive| -> Result<u32, ConfigError> {
        let arg = one_arg(d)?;
        arg.text
            .parse()
            .ok()
            .filter(|n| (1..=100).contains(n))
            .ok_or_else(|| {
                ConfigError::at(
                    &arg.pos,
                    format!("`{}` takes a number from 1 to 100", d.name.text),
                )
            })
    };
    for d in option.block.as_deref().unwrap_or_default() {
        match d.name.text.as_str() {
            "interval" => check.interval = values::duration(one_arg(d)?)?,
            "timeout" => check.timeout = values::duration(one_arg(d)?)?,
            "passes" => check.passes = count(d)?,
            "fails" => check.fails = count(d)?,
            "host" => {
                let arg = one_arg(d)?;
                // `name` or `name:port`, sent as the probe's Host field.
                let (name, port) = match arg.text.rsplit_once(':') {
                    Some((name, port)) if !name.contains(':') => (name, Some(port)),
                    _ => (arg.text.as_str(), None),
                };
                let mut host = values::host_name(name, arg)?;
                if let Some(port) = port {
                    let valid_digits = !port.is_empty()
                        && !port.starts_with('0')
                        && port.bytes().all(|b| b.is_ascii_digit());
                    let port = valid_digits
                        .then(|| port.parse::<u16>().ok())
                        .flatten()
                        .filter(|&p| p > 0)
                        .ok_or_else(|| {
                            ConfigError::at(&arg.pos, format!("invalid port in `{}`", arg.text))
                        })?;
                    host = format!("{host}:{port}");
                }
                check.host = Some(host);
            }
            "expect" => {
                if d.args.is_empty() {
                    return Err(ConfigError::at(&d.name.pos, "`expect` needs statuses")
                        .with_hint("like: expect 2xx, or expect 200 204"));
                }
                check.expect = d
                    .args
                    .iter()
                    .map(|arg| {
                        let text = arg.text.as_str();
                        let range = match text.strip_suffix("xx") {
                            Some(class) => class
                                .parse::<u16>()
                                .ok()
                                .filter(|c| (1..=5).contains(c))
                                .map(|c| (c * 100, c * 100 + 99)),
                            None => text
                                .parse::<u16>()
                                .ok()
                                .filter(|s| (100..=599).contains(s))
                                .map(|s| (s, s)),
                        };
                        range.ok_or_else(|| {
                            ConfigError::at(&arg.pos, format!("invalid status `{text}`"))
                                .with_hint("a status like 200, or a class like 2xx")
                        })
                    })
                    .collect::<Result<_, _>>()?;
            }
            _ => return Err(unknown(&d.name, "health option", HEALTH_OPTIONS)),
        }
    }
    if check.interval < std::time::Duration::from_millis(100) {
        return Err(ConfigError::at(
            &option.name.pos,
            "health check `interval` must be at least 100ms",
        ));
    }
    if check.timeout.is_zero() || check.timeout > check.interval {
        return Err(ConfigError::at(
            &option.name.pos,
            "health check `timeout` must be above zero and at most `interval`",
        )
        .with_hint("use healthCheck /health with interval 5s and timeout 2s"));
    }
    Ok(check)
}

/// The TLS settings a `tls_*` option writes into: the first HTTPS upstream's
/// (copied to the others once all options are read). Refused when the route
/// has no HTTPS upstream, where the option could only be a mistake.
fn upstream_tls<'a>(
    spec: &'a mut ProxySpec,
    option: &Directive,
) -> Result<&'a mut UpstreamTls, ConfigError> {
    spec.upstreams
        .iter_mut()
        .find_map(|u| u.tls.as_mut())
        .ok_or_else(|| {
            ConfigError::at(
                &option.name.pos,
                format!("`{}` needs an https:// upstream", option.name.text),
            )
            .with_hint("like: reverseProxy https://api.internal:8443")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health_of(text: &str) -> Result<Option<HealthCheck>, String> {
        let config = crate::load_str("t", text, &|_| None).map_err(|e| e.to_string())?;
        match &config.sites[0].routes[0].handler {
            Handler::Proxy(spec) => Ok(spec.health.as_deref().cloned()),
            _ => panic!("not a proxy"),
        }
    }

    #[test]
    fn health_checks_parse_with_defaults_and_options() {
        let site =
            |body: &str| format!("http://a.test {{\n  proxy a:80 b:80 {{\n{body}\n  }}\n}}\n");
        let check = health_of(&site("    health /healthz")).unwrap().unwrap();
        assert_eq!(check, HealthCheck::new("/healthz".into()));
        assert!(check.accepts(204) && check.accepts(302) && !check.accepts(503));
        assert_eq!(health_of(&site("")).unwrap(), None, "off unless asked for");

        let check = health_of(&site(
            "    health /status?deep=1 {\n      interval 500ms\n      timeout 200ms\n      expect 200 4xx\n      passes 1\n      fails 5\n      host api.internal:8080\n    }",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(check.path, "/status?deep=1");
        assert_eq!(check.interval, std::time::Duration::from_millis(500));
        assert_eq!(check.timeout, std::time::Duration::from_millis(200));
        assert_eq!(check.expect, vec![(200, 200), (400, 499)]);
        assert_eq!((check.passes, check.fails), (1, 5));
        assert_eq!(check.host.as_deref(), Some("api.internal:8080"));
    }

    #[test]
    fn a_route_speaks_one_transport() {
        let transports = |text: &str| -> Result<Vec<Transport>, String> {
            let config = crate::load_str("t", text, &|_| None).map_err(|e| e.to_string())?;
            match &config.sites[0].routes[0].handler {
                Handler::Proxy(spec) => Ok(spec.upstreams.iter().map(|u| u.transport).collect()),
                _ => panic!("not a proxy"),
            }
        };
        let site = |body: &str| format!("http://a.test {{\n  {body}\n}}\n");
        assert_eq!(
            transports(&site("proxy h2c://a:50051 h2c://b:50051")).unwrap(),
            [Transport::Http2, Transport::Http2]
        );
        assert_eq!(
            transports(&site(
                "proxy https://a https://b {\n    transport http2\n  }"
            ))
            .unwrap(),
            [Transport::Http2, Transport::Http2]
        );
        assert_eq!(transports(&site("proxy a:80")).unwrap(), [Transport::Http1]);
        let mixed = transports(&site("proxy h2c://a:50051 b:80")).unwrap_err();
        assert!(mixed.contains("different HTTP versions"), "{mixed}");
        let bad = transports(&site("proxy a:80 {\n    transport http3\n  }")).unwrap_err();
        assert!(bad.contains("unknown transport"), "{bad}");

        // Unix sockets with h2c+unix: and transport http2 compile identically.
        let via_scheme =
            crate::load_str("t", &site("reverseProxy h2c+unix:/run/grpc.sock"), &|_| {
                None
            })
            .unwrap();
        let via_option = crate::load_str(
            "t",
            &site("reverseProxy unix:/run/grpc.sock {\n    transport http2\n  }"),
            &|_| None,
        )
        .unwrap();
        let (Handler::Proxy(a), Handler::Proxy(b)) = (
            &via_scheme.sites[0].routes[0].handler,
            &via_option.sites[0].routes[0].handler,
        ) else {
            panic!("not a proxy");
        };
        assert_eq!(a.upstreams, b.upstreams);
        assert_eq!(a.upstreams[0].label(), "h2c+unix:/run/grpc.sock");

        // Mixed h2c+unix: and h2c:// work together; mixed h2c+unix: and unix: fail.
        assert_eq!(
            transports(&site(
                "reverseProxy h2c+unix:/run/a.sock, h2c://127.0.0.1:50051"
            ))
            .unwrap(),
            [Transport::Http2, Transport::Http2]
        );
        let mixed_unix =
            transports(&site("reverseProxy h2c+unix:/run/a.sock, unix:/run/b.sock")).unwrap_err();
        assert!(
            mixed_unix.contains("different HTTP versions"),
            "{mixed_unix}"
        );
    }

    #[test]
    fn bad_health_checks_are_refused() {
        let site = |body: &str| format!("http://a.test {{\n  proxy a:80 {{\n{body}\n  }}\n}}\n");
        for (body, error) in [
            ("health healthz", "invalid health check path"),
            ("health /a#b", "invalid health check path"),
            ("health /h {\nexpect 2x\n}", "invalid status `2x`"),
            ("health /h {\nexpect 600\n}", "invalid status `600`"),
            ("health /h {\nexpect 6xx\n}", "invalid status `6xx`"),
            ("health /h {\nfails 0\n}", "from 1 to 100"),
            ("health /h {\ninterval 50ms\n}", "at least 100ms"),
            (
                "health /h {\ninterval 1s\ntimeout 2s\n}",
                "at most `interval`",
            ),
            ("health /h {\nhost bad_host!\n}", "invalid host name"),
            ("health /h {\nhost a.test:0\n}", "invalid port"),
            ("health /h {\nhost a.test:00443\n}", "invalid port"),
            ("health /h {\nhost a.test:+80\n}", "invalid port"),
            ("health /h {\npath /x\n}", "unknown health option"),
        ] {
            let got = health_of(&site(&format!("    {body}"))).unwrap_err();
            assert!(got.contains(error), "{body}: {got}");
        }
    }

    #[test]
    fn https_upstreams_verify_with_the_system_roots_or_a_given_ca() {
        struct Upstreams {
            upstreams: Vec<crate::model::UpstreamAddr>,
        }
        let proxy = |text: &str| -> Upstreams {
            let config = crate::load_str("t", text, &|_| None).unwrap();
            match &config.sites[0].routes[0].handler {
                Handler::Proxy(spec) => Upstreams {
                    upstreams: spec.upstreams.clone(),
                },
                _ => panic!("not a proxy"),
            }
        };
        let spec = proxy("http://a.test {\n  proxy https://api.internal:8443\n}\n");
        let tls = spec.upstreams[0].tls.as_ref().expect("https");
        assert_eq!(
            (&tls.server_name, &tls.ca),
            (&None, &None),
            "system roots, host as SNI"
        );
        assert_eq!(spec.upstreams[0].label(), "https://api.internal:8443");

        let spec = proxy(
            "http://a.test {\n  proxy https://10.0.0.5 https://10.0.0.6 http://10.0.0.7 {\n    tls_server_name API.internal\n    tls_ca /etc/caph/internal-ca.pem\n  }\n}\n",
        );
        for u in &spec.upstreams[..2] {
            let tls = u.tls.as_ref().unwrap();
            assert_eq!(tls.server_name.as_deref(), Some("api.internal"));
            assert_eq!(
                tls.ca.as_deref(),
                Some(std::path::Path::new("/etc/caph/internal-ca.pem"))
            );
        }
        assert_eq!(spec.upstreams[2].tls, None, "a plain upstream stays plain");

        let e = crate::load_str(
            "t",
            "http://a.test {\n  proxy 10.0.0.7 {\n    tls_ca ca.pem\n  }\n}\n",
            &|_| None,
        )
        .unwrap_err();
        assert!(e.message.contains("needs an https:// upstream"), "{e}");

        for option in ["tlsCa /etc/caph/ca.pem", "tlsServerName api.internal"] {
            let e = crate::load_str(
                "t",
                &format!("http://a.test {{\n  reverseProxy unix:/run/app.sock {{\n    {option}\n  }}\n}}\n"),
                &|_| None,
            )
            .unwrap_err();
            assert!(
                e.message.contains("needs an https:// upstream"),
                "{option}: {e}"
            );
        }

        // Mixed HTTPS + Unix route keeps TLS settings strictly on HTTPS upstreams.
        let mixed = proxy(
            "http://a.test {\n  reverseProxy https://10.0.0.5:8443, unix:/run/app.sock {\n    tlsCa /etc/caph/ca.pem\n    tlsServerName api.internal\n  }\n}\n",
        );
        assert!(mixed.upstreams[0].tls.is_some());
        assert_eq!(mixed.upstreams[1].tls, None);
    }

    #[test]
    fn balance_policies_and_their_arguments() {
        let balance = |options: &str| -> Result<Balance, crate::ConfigError> {
            let text = format!(
                "http://a.test {{\n  proxy 10.0.0.1:80 10.0.0.2:80 {{\n    {options}\n  }}\n}}\n"
            );
            let config = crate::load_str("t", &text, &|_| None)?;
            match &config.sites[0].routes[0].handler {
                Handler::Proxy(spec) => Ok(spec.balance.clone()),
                _ => panic!("not a proxy"),
            }
        };
        assert_eq!(
            balance("balance weighted 3 1").unwrap(),
            Balance::Weighted(vec![3, 1])
        );
        assert_eq!(balance("balance p2c_ewma").unwrap(), Balance::P2cEwma);
        assert_eq!(balance("balance ip_hash").unwrap(), Balance::IpHash);
        assert_eq!(
            balance("balance header X-Tenant").unwrap(),
            Balance::Header("x-tenant".into())
        );
        let e = balance("balance weighted 3").unwrap_err();
        assert!(
            e.message.contains("one weight per upstream (2), got 1"),
            "{e}"
        );
        assert!(
            balance("balance weighted 3 0").is_err(),
            "weights start at 1"
        );
        assert!(balance("balance header").is_err());
        assert!(balance("balance header Bad:Name").is_err());
        let e = balance("balance least_conn 5").unwrap_err();
        assert!(e.message.contains("takes no arguments"), "{e}");
        let e = balance("balance leastconn").unwrap_err();
        assert_eq!(e.hint.as_deref(), Some("did you mean `leastBusy`?"));
    }
}
