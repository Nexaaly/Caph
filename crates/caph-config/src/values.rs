//! Parsing single argument values: durations, sizes, ports, status codes,
//! CIDRs, host names and upstream addresses. Each returns a positioned error.

use std::{net::IpAddr, time::Duration};

use crate::{
    ConfigError,
    lexer::Token,
    model::{Cidr, Transport, UpstreamAddr, UpstreamTls},
};

/// Upper bound on any configured timeout or interval (`u32::MAX` seconds, ~136
/// years): generous enough for any real config while guaranteeing
/// `Instant::now() + d` and `SystemTime::now() + d` cannot overflow and panic.
pub const MAX_DURATION: Duration = Duration::from_secs(u32::MAX as u64);

/// `500ms`, `10s`, `5m`, `2h`.
pub fn duration(token: &Token) -> Result<Duration, ConfigError> {
    let text = token.text.as_str();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let value: u64 = digits.parse().map_err(|_| bad_duration(token))?;
    let duration = match unit {
        "ms" => Duration::from_millis(value),
        "s" => Duration::from_secs(value),
        "m" => Duration::from_secs(value.checked_mul(60).ok_or_else(|| bad_duration(token))?),
        "h" => Duration::from_secs(value.checked_mul(3600).ok_or_else(|| bad_duration(token))?),
        _ => return Err(bad_duration(token)),
    };
    if duration > MAX_DURATION {
        return Err(ConfigError::at(
            &token.pos,
            format!("duration `{}` is too large", token.text),
        )
        .with_hint("use a duration of at most 4294967295s"));
    }
    Ok(duration)
}

fn bad_duration(token: &Token) -> ConfigError {
    ConfigError::at(&token.pos, format!("invalid duration `{}`", token.text))
        .with_hint("use a number with ms, s, m or h, like 30s")
}

/// A byte count: `1048576`, or a number with an SI unit (`KB`, `MB`, `GB`,
/// powers of 1000) or an IEC one (`KiB`, `MiB`, `GiB`, powers of 1024),
/// each meaning exactly what its name says.
pub fn size(token: &Token) -> Result<u64, ConfigError> {
    let text = token.text.as_str();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let value: u64 = digits.parse().map_err(|_| bad_size(token))?;
    let multiplier: u64 = match unit {
        "" | "B" => 1,
        "KB" => 1000,
        "MB" => 1000 * 1000,
        "GB" => 1000 * 1000 * 1000,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        _ => return Err(bad_size(token)),
    };
    value.checked_mul(multiplier).ok_or_else(|| bad_size(token))
}

fn bad_size(token: &Token) -> ConfigError {
    ConfigError::at(&token.pos, format!("invalid size `{}`", token.text))
        .with_hint("use bytes or a number with KB, MB, GB, KiB, MiB or GiB, like 64MB")
}

pub fn port(token: &Token) -> Result<u16, ConfigError> {
    match token.text.parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(ConfigError::at(
            &token.pos,
            format!("invalid port `{}`", token.text),
        )),
    }
}

pub fn status(token: &Token) -> Result<u16, ConfigError> {
    match token.text.parse::<u16>() {
        Ok(code) if (100..=599).contains(&code) && token.text.len() == 3 => Ok(code),
        _ => Err(ConfigError::at(
            &token.pos,
            format!("invalid status code `{}`", token.text),
        )),
    }
}

pub fn cidr(token: &Token) -> Result<Cidr, ConfigError> {
    let bad = || {
        ConfigError::at(
            &token.pos,
            format!("invalid address or CIDR `{}`", token.text),
        )
    };
    let (addr, prefix) = match token.text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (token.text.as_str(), None),
    };
    let addr: IpAddr = addr.parse().map_err(|_| bad())?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|&p| p <= max).ok_or_else(bad)?,
        None => max,
    };
    Ok(Cidr { addr, prefix })
}

/// A DNS name or IP literal; lowercased. Rejects anything that could confuse
/// routing or a Host header.
pub fn host_name(text: &str, token: &Token) -> Result<String, ConfigError> {
    if text.parse::<IpAddr>().is_ok() {
        return Ok(text.to_owned());
    }
    let valid = !text.is_empty()
        && text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if valid {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(ConfigError::at(
            &token.pos,
            format!("invalid host name `{text}`"),
        ))
    }
}

/// `host:port`, `[v6]:port`, `http://host[:port]`, `https://host[:port]`,
/// `h2c://host[:port]` (cleartext HTTP/2). Without a port, plain upstreams
/// use 80 and TLS upstreams 443.
pub fn upstream(token: &Token) -> Result<UpstreamAddr, ConfigError> {
    let text = token.text.as_str();
    if text.starts_with("unix:") {
        return Err(ConfigError::at(
            &token.pos,
            format!("Unix socket upstreams are not supported yet: `{text}`"),
        )
        .with_hint("have the upstream listen on 127.0.0.1:<port>"));
    }
    let (tls, transport, rest) = if let Some(rest) = text.strip_prefix("https://") {
        (true, Transport::Http1, rest)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (false, Transport::Http1, rest)
    } else if let Some(rest) = text.strip_prefix("h2c://") {
        (false, Transport::Http2, rest)
    } else if text.contains("://") {
        return Err(ConfigError::at(
            &token.pos,
            format!("unsupported upstream scheme in `{text}`"),
        )
        .with_hint("use http://, https:// or h2c://"));
    } else {
        (false, Transport::Http1, text)
    };
    if rest.contains('/') {
        return Err(ConfigError::at(
            &token.pos,
            format!("an upstream is an address, not a URL: `{text}`"),
        )
        .with_hint("path prefixes belong in a `rewrite`, not in the upstream"));
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (addr, after) = v6
            .split_once(']')
            .ok_or_else(|| ConfigError::at(&token.pos, "unclosed `[` in IPv6 upstream"))?;
        (addr.to_owned(), after.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (rest.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => self::port(&Token {
            text: p.to_owned(),
            ..token.clone()
        })?,
        None if tls => 443,
        None => 80,
    };
    let host = host_name(&host, token)?;
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        return Err(ConfigError::at(
            &token.pos,
            format!("`{host}` means any address for listening, not one to connect to"),
        )
        .with_hint("use 127.0.0.1, ::1 or the upstream's own address"));
    }
    Ok(UpstreamAddr {
        host,
        port,
        tls: tls.then(UpstreamTls::default),
        transport,
    })
}

/// An RFC 9110 token (section 5.6.2), the syntax of a field name.
pub fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Pos, lexer::Kind};

    fn tok(text: &str) -> Token {
        Token {
            kind: Kind::Word,
            text: text.into(),
            quoted: false,
            pos: Pos {
                file: "G".into(),
                line: 1,
                col: 1,
            },
        }
    }

    #[test]
    fn upstreams_that_cannot_be_connected_to_are_refused() {
        for (text, expect) in [
            ("0.0.0.0:8080", "any address"),
            ("[::]:8080", "any address"),
            ("unix:/run/app.sock", "not supported yet"),
        ] {
            let e = upstream(&tok(text)).unwrap_err();
            assert!(e.message.contains(expect), "{text}: {}", e.message);
        }
        assert!(upstream(&tok("127.0.0.1:8080")).is_ok());
    }

    #[test]
    fn durations() {
        assert_eq!(duration(&tok("250ms")).unwrap(), Duration::from_millis(250));
        assert_eq!(duration(&tok("30s")).unwrap(), Duration::from_secs(30));
        assert_eq!(duration(&tok("2m")).unwrap(), Duration::from_secs(120));
        assert_eq!(duration(&tok("1h")).unwrap(), Duration::from_secs(3600));
        assert_eq!(
            duration(&tok("8761h")).unwrap(),
            Duration::from_secs(8761 * 3600)
        );
        assert_eq!(duration(&tok("4294967295s")).unwrap(), MAX_DURATION);
        for bad in [
            "30",
            "s",
            "1.5s",
            "-1s",
            "10d",
            "4294967296s",
            "18446744073709551615s",
            "18446744073709551615ms",
        ] {
            assert!(duration(&tok(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(size(&tok("4096")).unwrap(), 4096);
        assert_eq!(size(&tok("64MB")).unwrap(), 64_000_000);
        assert_eq!(size(&tok("64MiB")).unwrap(), 64 << 20);
        assert_eq!(size(&tok("2GiB")).unwrap(), 2 << 30);
        assert_eq!(size(&tok("512B")).unwrap(), 512);
        for bad in [
            "MB",
            "1.5MB",
            "-1MB",
            "64mb",
            "64 MB",
            "10TB",
            "99999999999999999999GiB",
        ] {
            assert!(size(&tok(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn upstreams() {
        let u = upstream(&tok("127.0.0.1:8081")).unwrap();
        assert_eq!((u.host.as_str(), u.port, u.tls), ("127.0.0.1", 8081, None));
        assert_eq!(upstream(&tok("https://api.internal")).unwrap().port, 443);
        assert_eq!(
            upstream(&tok("App.Local")).unwrap(),
            UpstreamAddr {
                host: "app.local".into(),
                port: 80,
                tls: None,
                transport: Transport::Http1,
            }
        );
        let h2c = upstream(&tok("h2c://grpc.internal:50051")).unwrap();
        assert_eq!(
            (h2c.port, &h2c.tls, h2c.transport),
            (50051, &None, Transport::Http2)
        );
        assert_eq!(h2c.label(), "h2c://grpc.internal:50051");
        assert_eq!(upstream(&tok("h2c://grpc.internal")).unwrap().port, 80);
        let v6 = upstream(&tok("[::1]:9000")).unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 9000));
        assert_eq!(v6.authority(), "[::1]:9000");
        for bad in [
            "http://a/b",
            "ftp://a",
            "a:0",
            "a:99999",
            "bad host",
            "-a.com",
        ] {
            assert!(upstream(&tok(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn cidrs_and_statuses() {
        assert_eq!(cidr(&tok("10.0.0.0/8")).unwrap().prefix, 8);
        assert_eq!(cidr(&tok("::1")).unwrap().prefix, 128);
        assert!(cidr(&tok("10.0.0.0/33")).is_err());
        assert_eq!(status(&tok("404")).unwrap(), 404);
        assert!(status(&tok("99")).is_err());
        assert!(status(&tok("0404")).is_err());
    }
}
