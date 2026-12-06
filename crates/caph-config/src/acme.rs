//! How automatic certificates are obtained: the ACME global options
//! (`acme_ca`, `acme_ca_root`, `acme_profile`, `storage`, `acme_dns`) and
//! the checks on the names they are obtained for.
//!
//! `acme_dns <zone> [ns <host>] [{ port  listen  resolver  wildcard }]` turns
//! on DNS-01 (RFC 8555 section 8.4) through a zone delegated to this server:
//! each domain needs one `_acme-challenge.<domain> CNAME <domain>.<zone>.`
//! record, and Caph answers the TXT lookups itself. The name server host
//! must lie outside the zone, so the delegation needs no glue records.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use crate::{
    ConfigError,
    compile::{one_arg, unknown},
    lexer::Token,
    model::{Acme, AcmeDns, LETS_ENCRYPT, LETS_ENCRYPT_STAGING},
    names,
    parse::Directive,
    values,
};

const DNS_OPTIONS: &[&str] = &["port", "listen", "resolver", "wildcard"];

/// Applies `d` if it is an ACME option; `false` if it is not one.
pub(crate) fn option(d: &Directive, acme: &mut Acme) -> Result<bool, ConfigError> {
    match names::GLOBAL.resolve(&d.name.text) {
        "acme_ca" => {
            let arg = one_arg(d)?;
            acme.directory = match arg.text.as_str() {
                "letsEncrypt" | "letsencrypt" => LETS_ENCRYPT.to_owned(),
                "letsEncryptStaging" | "letsencrypt_staging" => LETS_ENCRYPT_STAGING.to_owned(),
                url if url.starts_with("https://") && url.len() > "https://".len() => {
                    url.to_owned()
                }
                _ => {
                    return Err(ConfigError::at(
                        &arg.pos,
                        format!("invalid ACME directory `{}`", arg.text),
                    )
                    .with_hint(
                        "use letsEncrypt, letsEncryptStaging, or an https:// directory URL",
                    ));
                }
            };
        }
        "acme_ca_root" => acme.ca_root = Some(PathBuf::from(&one_arg(d)?.text)),
        "acme_profile" => {
            let arg = one_arg(d)?;
            if arg.text.is_empty()
                || !arg
                    .text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ConfigError::at(
                    &arg.pos,
                    format!("invalid ACME profile `{}`", arg.text),
                )
                .with_hint("like: certificateProfile shortlived"));
            }
            acme.profile = Some(arg.text.clone());
        }
        "storage" => {
            let arg = one_arg(d)?;
            let path = PathBuf::from(&arg.text);
            if !path.is_absolute() {
                return Err(ConfigError::at(
                    &arg.pos,
                    "storage must be an absolute path",
                ));
            }
            acme.storage = Some(path);
        }
        "acme_dns" => {
            if acme.dns.is_some() {
                return Err(ConfigError::at(&d.name.pos, "`dnsValidation` is set twice"));
            }
            acme.dns = Some(acme_dns(d)?);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn acme_dns(d: &Directive) -> Result<AcmeDns, ConfigError> {
    let (zone_token, ns_token) = match d.args.as_slice() {
        [zone] => (zone, None),
        [zone, keyword, ns] if matches!(keyword.text.as_str(), "nameServer" | "ns") => {
            (zone, Some(ns))
        }
        _ => {
            return Err(ConfigError::at(
                &d.name.pos,
                "`dnsValidation` takes a zone and optionally `nameServer <host>`",
            )
            .with_hint("like: dnsValidation acme.example.com"));
        }
    };
    let zone = dns_name(zone_token)?;
    // RFC 2142 / RFC 1035 section 2.3.4: SOA mailbox `hostmaster.<zone>` must
    // fit within the 253-character DNS text limit.
    if "hostmaster.".len() + zone.len() > 253 {
        return Err(ConfigError::at(
            &zone_token.pos,
            format!("`{zone}` is too long for a dnsValidation zone"),
        )
        .with_hint("use a shorter dnsValidation zone"));
    }
    let ns = match ns_token {
        Some(token) => dns_name(token)?,
        // `acme.example.com` -> `acme-ns.example.com`: next to the zone, in
        // its parent, so no glue is needed.
        None => {
            let (first, parent) = zone.split_once('.').expect("dns_name has two labels");
            let candidate = format!("{first}-ns.{parent}");
            if first.len() + 3 > 63 || candidate.len() > 253 {
                return Err(ConfigError::at(
                    &zone_token.pos,
                    format!("default name server `{candidate}` is too long"),
                )
                .with_hint("pass an explicit `nameServer <host>` or use a shorter zone"));
            }
            candidate
        }
    };
    // RFC 1034 section 4.2.1: a name server inside its own zone needs glue
    // at the parent, which the one-line setup deliberately avoids.
    if ns == zone || ns.ends_with(&format!(".{zone}")) {
        return Err(ConfigError::at(
            &ns_token.unwrap_or(zone_token).pos,
            format!("the name server `{ns}` lies inside the zone `{zone}`"),
        )
        .with_hint("name a host outside the zone, like acme-ns.example.com"));
    }
    let mut dns = AcmeDns {
        zone,
        ns,
        port: 53,
        listen: Vec::new(),
        resolver: None,
        wildcard: Vec::new(),
    };
    for option in d.block.as_deref().unwrap_or_default() {
        match option.name.text.as_str() {
            "port" => dns.port = values::port(one_arg(option)?)?,
            "listen" => {
                if option.args.is_empty() {
                    return Err(ConfigError::at(
                        &option.name.pos,
                        "`listen` needs at least one address",
                    ));
                }
                for arg in &option.args {
                    let ip = arg.text.parse::<IpAddr>().map_err(|_| {
                        ConfigError::at(&arg.pos, format!("invalid address `{}`", arg.text))
                    })?;
                    dns.listen.push(ip);
                }
            }
            "resolver" => {
                let arg = one_arg(option)?;
                let text = &arg.text;
                // An address alone means port 53.
                let resolver = text
                    .parse::<SocketAddr>()
                    .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|_| {
                        ConfigError::at(&arg.pos, format!("invalid resolver `{text}`"))
                            .with_hint("an address, optionally with :port")
                    })?;
                dns.resolver = Some(resolver);
            }
            "wildcard" => {
                if option.args.is_empty() {
                    return Err(ConfigError::at(
                        &option.name.pos,
                        "`wildcard` needs at least one domain",
                    ));
                }
                for arg in &option.args {
                    let domain = dns_name(arg)?;
                    if domain.len() + 1 + dns.zone.len() > 253 {
                        return Err(ConfigError::at(
                            &arg.pos,
                            format!(
                                "`{domain}` is too long for DNS validation through `{}`",
                                dns.zone
                            ),
                        )
                        .with_hint("use a shorter dnsValidation zone"));
                    }
                    dns.wildcard.push(domain);
                }
            }
            _ => return Err(unknown(&option.name, "acme_dns option", DNS_OPTIONS)),
        }
    }
    Ok(dns)
}

/// A domain name of at least two labels (not an address), lower case.
fn dns_name(token: &Token) -> Result<String, ConfigError> {
    let name = values::host_name(&token.text, token)?;
    if name.parse::<IpAddr>().is_ok() || !name.contains('.') {
        return Err(ConfigError::at(
            &token.pos,
            format!("`{}` is not a domain name", token.text),
        ));
    }
    Ok(name)
}

/// An automatic certificate needs a name a public CA can validate: over
/// HTTP-01, no wildcards, IP literals or `localhost`; a wildcard needs
/// DNS-01 (RFC 8555 section 7.1.3), so `acme_dns`.
pub(crate) fn check_managed_name(
    name: &str,
    token: &Token,
    dns: Option<&AcmeDns>,
) -> Result<(), ConfigError> {
    let problem = if name.starts_with('*') && dns.is_none() {
        Some("a wildcard certificate needs DNS validation")
    } else if !name.contains('.')
        || name == "localhost"
        || name.ends_with(".localhost")
        || name.parse::<std::net::IpAddr>().is_ok()
    {
        Some("a public CA cannot issue a certificate for this name")
    } else {
        None
    };
    if let Some(problem) = problem {
        let hint = if name.starts_with('*') {
            "set `dnsValidation <zone>` in the global options (DNS-01), or add `tls cert.pem key.pem`"
        } else {
            "add `tls cert.pem key.pem` to this site, or serve it over http://"
        };
        return Err(ConfigError::at(&token.pos, format!("`{name}`: {problem}")).with_hint(hint));
    }
    // The TXT record lives at `<base>.<zone>`, and a base is the name or a
    // parent of it (RFC 1035 section 2.3.4: 255 octets on the wire, so 253
    // as text).
    if let Some(dns) = dns {
        let base = name.trim_start_matches("*.");
        if base.len() + 1 + dns.zone.len() > 253 {
            return Err(ConfigError::at(
                &token.pos,
                format!(
                    "`{name}` is too long for DNS validation through `{}`",
                    dns.zone
                ),
            )
            .with_hint("use a shorter dnsValidation zone"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{AcmeDns, load_str};

    fn dns(global: &str, sites: &str) -> Result<Option<AcmeDns>, String> {
        load_str("G", &format!("{{\n{global}\n}}\n{sites}"), &|_| None)
            .map(|c| c.global.acme.dns)
            .map_err(|e| format!("{} ({})", e.message, e.hint.unwrap_or_default()))
    }

    #[test]
    fn acme_dns_defaults_its_name_server_outside_the_zone() {
        let d = dns("  acme_dns ACME.Example.com", "a.example.com {\n}\n")
            .unwrap()
            .unwrap();
        assert_eq!(
            (d.zone.as_str(), d.ns.as_str()),
            ("acme.example.com", "acme-ns.example.com")
        );
        assert_eq!((d.port, d.listen.len(), d.resolver), (53, 0, None));
        let d = dns(
            "  acme_dns acme.example.com ns ns1.other.net {\n    port 5353\n    listen 127.0.0.1 ::1\n    resolver 127.0.0.1:5300\n    wildcard example.com\n  }",
            "",
        )
        .unwrap()
        .unwrap();
        assert_eq!(d.ns, "ns1.other.net");
        assert_eq!(d.port, 5353);
        assert_eq!(d.listen.len(), 2);
        assert_eq!(d.resolver.map(|r| r.port()), Some(5300));
        assert_eq!(d.wildcard, ["example.com"]);
    }

    #[test]
    fn acme_dns_mistakes_are_refused() {
        for (global, message) in [
            (
                "  acme_dns acme.example.com ns x.acme.example.com",
                "inside the zone",
            ),
            (
                "  acme_dns acme.example.com ns acme.example.com",
                "inside the zone",
            ),
            ("  acme_dns localhost", "not a domain name"),
            ("  acme_dns 192.0.2.1", "not a domain name"),
            ("  acme_dns a.com b.com", "takes a zone"),
            ("  acme_dns a.com {\n    port 0\n  }", "port"),
            (
                "  acme_dns a.com {\n    resolver dns.google\n  }",
                "invalid resolver",
            ),
            (
                "  acme_dns a.com {\n    zone b.com\n  }",
                "unknown acme_dns option",
            ),
            ("  acme_dns a.com\n  acme_dns b.com", "set twice"),
        ] {
            let error = dns(global, "").unwrap_err();
            assert!(error.contains(message), "{global}: {error}");
        }
    }

    #[test]
    fn wildcards_need_acme_dns_and_names_must_fit_the_zone() {
        let error = dns("", "*.example.com {\n}\n").unwrap_err();
        assert!(
            error.contains("needs DNS validation") && error.contains("dnsValidation"),
            "{error}"
        );
        assert!(
            dns(
                "  acme_dns acme.example.org",
                "*.example.com, example.com {\n}\n"
            )
            .is_ok()
        );
        let long = format!("{}.example.com", vec!["a".repeat(60); 3].join("."));
        let zone = format!("{}.example.org", "z".repeat(50));
        let error = dns(&format!("  acme_dns {zone}"), &format!("{long} {{\n}}\n")).unwrap_err();
        assert!(error.contains("too long"), "{error}");

        // A 61-char first label without an explicit nameServer would synthesize
        // a 64-char `{first}-ns` label, exceeding RFC 1035's 63-octet limit.
        let label61 = format!("{}.example.org", "a".repeat(61));
        let error = dns(&format!("  dnsValidation {label61}"), "").unwrap_err();
        assert!(error.contains("too long"), "{error}");
        assert!(
            dns(
                &format!("  dnsValidation {label61} nameServer ns1.example.org"),
                ""
            )
            .is_ok()
        );

        // A zone where `hostmaster.<zone>` exceeds 253 chars is rejected.
        let zone245 = format!(
            "{}.{}.{}.{}.org",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        assert!(zone245.len() > 242 && zone245.len() <= 253);
        let error = dns(
            &format!("  dnsValidation {zone245} nameServer ns1.example.org"),
            "",
        )
        .unwrap_err();
        assert!(error.contains("too long"), "{error}");

        // A `wildcard` entry whose `<domain>.<zone>` exceeds 253 chars is rejected.
        let error = dns(
            &format!("  dnsValidation {zone} {{\n    wildcard {long}\n  }}"),
            "",
        )
        .unwrap_err();
        assert!(error.contains("too long"), "{error}");
    }
}
