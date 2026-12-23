//! The global options block (`{ ... }` at the top of a Caphfile) into
//! [`Global`]: ports, admin socket, timeouts, trusted proxies, connection
//! caps, logging and ACME settings.

use std::path::PathBuf;

use crate::{
    ConfigError,
    compile::{block, one_arg, unknown},
    model::{
        Acme, AlertFormat, AlertTarget, DEFAULT_MAX_CONNECTIONS_PER_IP, Global, Http2AltSvc,
        Http2Config, Http2ContentLength, LETS_ENCRYPT, ServerTimeouts,
    },
    names,
    parse::Directive,
    values,
};

const ALERT_FORMATS: &[&str] = &["ntfy", "slack", "discord", "json"];
const HTTP2_ALT_SVC: &[&str] = &["header", "frame", "off"];
const HTTP2_CONTENT_LENGTH: &[&str] = &["always", "minimal"];

pub(crate) fn compile_global(directives: &[Directive]) -> Result<Global, ConfigError> {
    let mut global = Global {
        admin: PathBuf::from("/run/caph/admin.sock"),
        http_port: 80,
        https_port: 443,
        timeouts: ServerTimeouts::default(),
        http2: Http2Config::default(),
        trusted_proxies: Vec::new(),
        access_log: true,
        max_connections: None,
        max_connections_per_ip: Some(DEFAULT_MAX_CONNECTIONS_PER_IP),
        email: None,
        acme: Acme {
            directory: LETS_ENCRYPT.to_owned(),
            ca_root: None,
            profile: None,
            storage: None,
            dns: None,
        },
        alert: None,
    };
    for d in directives {
        match names::GLOBAL.resolve(&d.name.text) {
            "admin" => global.admin = PathBuf::from(&one_arg(d)?.text),
            "access_log" => {
                let arg = one_arg(d)?;
                global.access_log = match arg.text.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        return Err(ConfigError::at(&arg.pos, "accessLog is on or off"));
                    }
                };
            }
            "max_connections" => {
                let arg = one_arg(d)?;
                global.max_connections = match arg.text.as_str() {
                    "auto" => None,
                    _ => Some(count(arg, "maxConnections", "auto")? as usize),
                };
            }
            "max_connections_per_ip" => {
                let arg = one_arg(d)?;
                global.max_connections_per_ip = match arg.text.as_str() {
                    "off" => None,
                    _ => Some(count(arg, "maxConnectionsPerClient", "off")?),
                };
            }
            "http_port" => global.http_port = values::port(one_arg(d)?)?,
            "https_port" => global.https_port = values::port(one_arg(d)?)?,
            "email" => {
                let arg = one_arg(d)?;
                if !arg.text.contains('@') {
                    return Err(ConfigError::at(
                        &arg.pos,
                        format!("invalid email address `{}`", arg.text),
                    ));
                }
                global.email = Some(arg.text.clone());
            }
            "trusted_proxies" => {
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        &d.name.pos,
                        "trustedProxies needs at least one address or network",
                    ));
                }
                for arg in &d.args {
                    global.trusted_proxies.push(values::cidr(arg)?);
                }
            }
            "timeouts" => {
                for t in block(d)? {
                    match names::SERVER_TIMEOUTS.resolve(&t.name.text) {
                        "read_header" => {
                            global.timeouts.read_header = values::duration(one_arg(t)?)?
                        }
                        "idle" => global.timeouts.idle = values::duration(one_arg(t)?)?,
                        "body_idle" => global.timeouts.body_idle = values::duration(one_arg(t)?)?,
                        "grace" => global.timeouts.grace = values::duration(one_arg(t)?)?,
                        "min_body_rate" => {
                            global.timeouts.min_body_rate = values::rate(one_arg(t)?)?;
                        }
                        _ => return Err(names::SERVER_TIMEOUTS.unknown(&t.name, "timeout")),
                    }
                }
            }
            "http2" => {
                for opt in block(d)? {
                    match names::HTTP2.resolve(&opt.name.text) {
                        "alt_svc" => {
                            let arg = one_arg(opt)?;
                            global.http2.alt_svc = match arg.text.as_str() {
                                "header" => Http2AltSvc::Header,
                                "frame" => Http2AltSvc::Frame,
                                "off" => Http2AltSvc::Off,
                                _ => {
                                    return Err(unknown(arg, "http2 altSvc policy", HTTP2_ALT_SVC));
                                }
                            };
                        }
                        "content_length" => {
                            let arg = one_arg(opt)?;
                            global.http2.content_length = match arg.text.as_str() {
                                "always" => Http2ContentLength::Always,
                                "minimal" => Http2ContentLength::Minimal,
                                _ => {
                                    return Err(unknown(
                                        arg,
                                        "http2 contentLength policy",
                                        HTTP2_CONTENT_LENGTH,
                                    ));
                                }
                            };
                        }
                        _ => return Err(names::HTTP2.unknown(&opt.name, "http2 option")),
                    }
                }
            }
            "alert" => global.alert = Some(alert(d)?),
            _ if crate::acme::option(d, &mut global.acme)? => {}
            _ => return Err(names::GLOBAL.unknown(&d.name, "global option")),
        }
    }
    if global.http_port == global.https_port {
        return Err(ConfigError::at(
            &directives
                .first()
                .map(|d| d.name.pos.clone())
                .unwrap_or_default(),
            "httpPort and httpsPort must differ",
        ));
    }
    Ok(global)
}

/// `alert <https-url> [ntfy|slack|discord|json]`. Without a format, the
/// host decides: ntfy.sh, Slack and Discord webhooks are recognized, and
/// anything else receives our JSON object.
fn alert(d: &Directive) -> Result<AlertTarget, ConfigError> {
    let (url, format) = match d.args.as_slice() {
        [url] => (url, None),
        [url, format] => (url, Some(format)),
        _ => {
            return Err(
                ConfigError::at(&d.name.pos, "alert takes a URL and optionally a format")
                    .with_hint("alert https://ntfy.sh/<secret topic>"),
            );
        }
    };
    let bad = |why: &str| {
        ConfigError::at(&url.pos, format!("invalid alert URL: {why}"))
            .with_hint("an https:// URL, such as https://ntfy.sh/<secret topic>")
    };
    let rest = url
        .text
        .strip_prefix("https://")
        .ok_or_else(|| bad("only https:// (the URL is a secret on the wire)"))?;
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('@') {
        return Err(bad("it needs a host and no user:password@"));
    }
    if url
        .text
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad("control characters or spaces"));
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
        .to_ascii_lowercase();
    let format = match format {
        Some(f) => match f.text.as_str() {
            "ntfy" => AlertFormat::Ntfy,
            "slack" => AlertFormat::Slack,
            "discord" => AlertFormat::Discord,
            "json" => AlertFormat::Json,
            _ => return Err(unknown(f, "alert format", ALERT_FORMATS)),
        },
        None if host == "ntfy.sh" => AlertFormat::Ntfy,
        None if host == "hooks.slack.com" => AlertFormat::Slack,
        None if (host == "discord.com"
            || host.ends_with(".discord.com")
            || host == "discordapp.com")
            && path.starts_with("/api/webhooks/") =>
        {
            AlertFormat::Discord
        }
        None => AlertFormat::Json,
    };
    if format == AlertFormat::Ntfy {
        // ntfy topics: 1 to 64 of [-_A-Za-z0-9], the URL's last segment.
        let topic = path.split(['?', '#']).next().unwrap_or_default();
        let topic = topic.rsplit('/').next().unwrap_or_default();
        if topic.is_empty()
            || topic.len() > 64
            || !topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad(
                "an ntfy URL ends in its topic (1-64 of A-Z, a-z, 0-9, - and _)",
            ));
        }
    }
    Ok(AlertTarget {
        url: url.text.clone(),
        format,
    })
}

/// A positive connection count, or the option's keyword.
fn count(arg: &crate::lexer::Token, option: &str, keyword: &str) -> Result<u32, ConfigError> {
    match arg.text.parse::<u32>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(
            ConfigError::at(&arg.pos, format!("invalid {option} `{}`", arg.text))
                .with_hint(format!("a positive number of connections, or {keyword}")),
        ),
    }
}

#[cfg(test)]
mod tests {
    fn config(source: &str) -> Result<crate::Config, crate::ConfigError> {
        crate::load_str("test", source, &|_| None)
    }

    #[test]
    fn global_options() {
        let c = config("{\n  admin /tmp/n.sock\n  http_port 8000\n  https_port 8443\n  trusted_proxies 10.0.0.0/8 ::1\n  timeouts {\n    read_header 5s\n    grace 1m\n  }\n}\nhttp://a.com {\n}\n").unwrap();
        assert_eq!(c.global.admin.to_str(), Some("/tmp/n.sock"));
        assert_eq!(c.listeners[0].port, 8000);
        assert_eq!(c.global.trusted_proxies.len(), 2);
        assert_eq!(c.global.timeouts.read_header.as_secs(), 5);
        assert_eq!(c.global.timeouts.grace.as_secs(), 60);
    }

    #[test]
    fn alert_targets_and_their_formats() {
        use crate::model::AlertFormat::*;
        let target = |line: &str| {
            config(&format!("{{\n  {line}\n}}\n"))
                .map(|c| c.global.alert.unwrap())
                .map(|a| (a.url, a.format))
        };
        assert_eq!(
            target("alert https://ntfy.sh/caph-7f3k").unwrap(),
            ("https://ntfy.sh/caph-7f3k".to_owned(), Ntfy)
        );
        assert_eq!(
            target("alert https://hooks.slack.com/services/T/B/x")
                .unwrap()
                .1,
            Slack
        );
        assert_eq!(
            target("alert https://discord.com/api/webhooks/1/x")
                .unwrap()
                .1,
            Discord
        );
        assert_eq!(target("alert https://ops.example/hook").unwrap().1, Json);
        assert_eq!(
            target("alert https://ntfy.example:8443/t1 ntfy").unwrap().1,
            Ntfy
        );
        assert!(
            config("http://a.com {\n}\n")
                .unwrap()
                .global
                .alert
                .is_none()
        );
        for (line, message) in [
            ("alert http://ntfy.sh/t", "only https://"),
            ("alert https://user:pw@ops.example/x", "no user:password@"),
            ("alert https:///x", "needs a host"),
            ("alert https://ntfy.sh/", "ends in its topic"),
            ("alert https://ntfy.sh/a.b", "ends in its topic"),
        ] {
            let e = target(line).unwrap_err();
            assert!(e.message.contains(message), "{line}: {e}");
        }
        let e = target("alert https://ops.example/x pagerduty").unwrap_err();
        assert!(e.message.contains("alert format"), "{e}");
        assert!(target("alert").is_err());
    }

    #[test]
    fn alert_urls_are_redacted_everywhere_they_are_shown() {
        let c = config("{\n  alert https://ntfy.sh/secret-topic\n}\n").unwrap();
        let alert = c.global.alert.unwrap();
        assert_eq!(alert.redacted(), "https://ntfy.sh/…");
        assert!(!format!("{alert:?}").contains("secret"));
    }

    #[test]
    fn connection_caps_default_to_auto_and_512_per_client() {
        let c = config("http://a.com {\n}\n").unwrap();
        assert_eq!(c.global.max_connections, None, "auto");
        assert_eq!(c.global.max_connections_per_ip, Some(512));
        let c = config(
            "{\n  max_connections 20000\n  max_connections_per_ip off\n}\nhttp://a.com {\n}\n",
        )
        .unwrap();
        assert_eq!(c.global.max_connections, Some(20_000));
        assert_eq!(c.global.max_connections_per_ip, None);
        let c = config("{\n  max_connections auto\n  max_connections_per_ip 64\n}\n").unwrap();
        assert_eq!(
            (c.global.max_connections, c.global.max_connections_per_ip),
            (None, Some(64))
        );
        for bad in ["0", "-1", "lots", "off"] {
            let e = config(&format!("{{\n  max_connections {bad}\n}}\n")).unwrap_err();
            assert!(e.message.contains("invalid maxConnections"), "{bad}: {e}");
        }
        let e = config("{\n  max_connections_per_ip auto\n}\n").unwrap_err();
        assert_eq!(
            e.hint.as_deref(),
            Some("a positive number of connections, or off")
        );
    }

    #[test]
    fn min_body_rate_defaults_and_validates() {
        let default = config("http://a.com {\n}\n").unwrap();
        assert_eq!(default.global.timeouts.min_body_rate, Some(1024));

        for (line, expected) in [
            ("minBodyRate 64B/s", Some(64)),
            ("minBodyRate 1KiB/s", Some(1024)),
            ("min_body_rate 4KB/s", Some(4000)),
            ("minBodyRate 100MiB/s", Some(100 * 1024 * 1024)),
            ("minBodyRate off", None),
            ("min_body_rate off", None),
        ] {
            let c = config(&format!("{{\n  timeouts {{\n    {line}\n  }}\n}}\n")).unwrap();
            assert_eq!(c.global.timeouts.min_body_rate, expected, "{line}");
        }

        for bad in [
            "minBodyRate 0B/s",
            "minBodyRate 63B/s",
            "minBodyRate 101MiB/s",
            "minBodyRate 1KiB",
            "minBodyRate -1KiB/s",
            "minBodyRate fast",
            "minBodyRate",
        ] {
            assert!(
                config(&format!("{{\n  timeouts {{\n    {bad}\n  }}\n}}\n")).is_err(),
                "{bad}"
            );
        }

        let typo = config("{\n  timeouts {\n    minBodyRat 1KiB/s\n  }\n}\n").unwrap_err();
        assert_eq!(typo.hint.as_deref(), Some("did you mean `minBodyRate`?"));
    }

    #[test]
    fn http2_policies_default_compile_and_validate() {
        use crate::model::{Http2AltSvc, Http2Config, Http2ContentLength};

        let default = config("http://a.com {\n}\n").unwrap();
        assert_eq!(
            default.global.http2,
            Http2Config {
                alt_svc: Http2AltSvc::Header,
                content_length: Http2ContentLength::Always,
            }
        );

        let preferred =
            config("{\n  http2 {\n    altSvc frame\n    contentLength minimal\n  }\n}\n").unwrap();
        assert_eq!(
            preferred.global.http2,
            Http2Config {
                alt_svc: Http2AltSvc::Frame,
                content_length: Http2ContentLength::Minimal,
            }
        );

        let legacy =
            config("{\n  http2 {\n    alt_svc off\n    content_length always\n  }\n}\n").unwrap();
        assert_eq!(
            legacy.global.http2,
            Http2Config {
                alt_svc: Http2AltSvc::Off,
                content_length: Http2ContentLength::Always,
            }
        );

        let header = config("{\n  http2 {\n    altSvc header\n  }\n}\n").unwrap();
        assert_eq!(header.global.http2.alt_svc, Http2AltSvc::Header);

        assert!(config("{\n  http2 {\n    altSvc invalid\n  }\n}\n").is_err());
        assert!(config("{\n  http2 {\n    contentLength invalid\n  }\n}\n").is_err());
        assert!(config("{\n  http2 {\n    altSvc\n  }\n}\n").is_err());
        let typo = config("{\n  http2 {\n    altSv frame\n  }\n}\n").unwrap_err();
        assert_eq!(typo.hint.as_deref(), Some("did you mean `altSvc`?"));
        let typo_cl = config("{\n  http2 {\n    contentLengt minimal\n  }\n}\n").unwrap_err();
        assert_eq!(
            typo_cl.hint.as_deref(),
            Some("did you mean `contentLength`?")
        );
    }
}
