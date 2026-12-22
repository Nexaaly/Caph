//! Parsing single argument values: durations, sizes, ports, status codes,
//! CIDRs, host names and upstream addresses. Each returns a positioned error.

use std::{net::IpAddr, path::PathBuf, time::Duration};

use crate::{
    ConfigError, Pos,
    lexer::Token,
    model::{
        Cidr, MAX_CONFIGURABLE_BODY_RATE, MIN_CONFIGURABLE_BODY_RATE, Transport, UpstreamAddr,
        UpstreamTarget, UpstreamTls,
    },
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

/// A minimum sustained body transfer rate in bytes per second (`<size>/s` in
/// `64B/s..=100MiB/s`) or `off` (`None`).
pub fn rate(token: &Token) -> Result<Option<u64>, ConfigError> {
    if token.text == "off" {
        return Ok(None);
    }
    let Some(size_text) = token.text.strip_suffix("/s") else {
        return Err(bad_rate(token));
    };
    let size_tok = Token {
        text: size_text.to_owned(),
        ..token.clone()
    };
    let bytes_per_sec = self::size(&size_tok).map_err(|_| bad_rate(token))?;
    if !(MIN_CONFIGURABLE_BODY_RATE..=MAX_CONFIGURABLE_BODY_RATE).contains(&bytes_per_sec) {
        return Err(ConfigError::at(
            &token.pos,
            format!("rate `{}` must be between 64B/s and 100MiB/s", token.text),
        )
        .with_hint("use a rate like 1KiB/s or off"));
    }
    Ok(Some(bytes_per_sec))
}

fn bad_rate(token: &Token) -> ConfigError {
    ConfigError::at(&token.pos, format!("invalid rate `{}`", token.text))
        .with_hint("use a rate like 1KiB/s or off")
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

/// Validates an absolute Linux Unix domain socket path. Fails closed on
/// relative paths, abstract namespace sockets (`@`), ambiguous leading `//`,
/// trailing `/`, `..` traversal segments, NUL or ASCII control bytes, and
/// paths exceeding the 107 byte Linux `sockaddr_un.sun_path` limit (`unix(7)`).
pub(crate) fn validate_unix_path(path: &str, pos: &Pos) -> Result<PathBuf, ConfigError> {
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConfigError::at(
            pos,
            "Unix socket path must not contain NUL or control characters",
        ));
    }
    if path.starts_with('@') {
        return Err(ConfigError::at(
            pos,
            format!("abstract Unix sockets are not supported: `{path}`"),
        )
        .with_hint("use an absolute filesystem socket path starting with /"));
    }
    if !path.starts_with('/') {
        return Err(
            ConfigError::at(pos, format!("Unix socket path must be absolute: `{path}`"))
                .with_hint("use an absolute path starting with /, like unix:/run/app.sock"),
        );
    }
    if path.starts_with("//") {
        return Err(ConfigError::at(
            pos,
            format!("Unix socket path has ambiguous leading slashes: `{path}`"),
        )
        .with_hint("use `unix:/path/to.sock` or `unix:///path/to.sock`"));
    }
    if path.ends_with('/') {
        return Err(ConfigError::at(
            pos,
            format!("Unix socket path cannot end with `/`: `{path}`"),
        )
        .with_hint("point to a socket file, like unix:/run/app.sock"));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(ConfigError::at(
            pos,
            format!("Unix socket path cannot contain `..`: `{path}`"),
        )
        .with_hint("use a canonical absolute path without `..`"));
    }
    if path.len() > UpstreamAddr::MAX_UNIX_PATH_LEN {
        return Err(ConfigError::at(
            pos,
            format!(
                "Unix socket path is {} bytes, exceeding the {} byte Linux sun_path limit",
                path.len(),
                UpstreamAddr::MAX_UNIX_PATH_LEN
            ),
        )
        .with_hint("use a shorter socket path (at most 107 bytes)"));
    }
    Ok(PathBuf::from(path))
}

fn parse_unix_upstream(
    raw: &str,
    transport: Transport,
    token: &Token,
) -> Result<UpstreamAddr, ConfigError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConfigError::at(
            &token.pos,
            "Unix socket path must not contain NUL or control characters",
        ));
    }
    let path = if let Some(after_authority) = raw.strip_prefix("//") {
        if !after_authority.starts_with('/') {
            return Err(ConfigError::at(
                &token.pos,
                format!(
                    "Unix socket upstream `{}` must not carry an authority",
                    token.text
                ),
            )
            .with_hint("use `unix:/path/to.sock` or `unix:///path/to.sock`"));
        }
        after_authority
    } else {
        raw
    };
    let path = validate_unix_path(path, &token.pos)?;
    Ok(UpstreamAddr {
        target: UpstreamTarget::Unix(path),
        tls: None,
        transport,
    })
}

/// `host:port`, `[v6]:port`, `http://host[:port]`, `https://host[:port]`,
/// `h2c://host[:port]` (cleartext HTTP/2), `unix:/path`, `unix:///path`, or
/// `h2c+unix:/path`. Without a port, plain TCP upstreams use 80 and TLS
/// upstreams 443.
pub fn upstream(token: &Token) -> Result<UpstreamAddr, ConfigError> {
    let text = token.text.as_str();
    if text.starts_with("https+unix:")
        || text.starts_with("tls+unix:")
        || text.starts_with("unix+https:")
        || text.starts_with("unix+tls:")
    {
        return Err(ConfigError::at(
            &token.pos,
            "TLS is not supported on Unix socket upstreams",
        )
        .with_hint(
            "use `unix:/path/to.sock` for local sockets, or `https://host:port` for TLS over TCP",
        ));
    }
    if let Some(raw) = text.strip_prefix("h2c+unix:") {
        return parse_unix_upstream(raw, Transport::Http2, token);
    }
    if let Some(raw) = text.strip_prefix("unix:") {
        return parse_unix_upstream(raw, Transport::Http1, token);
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
        .with_hint("use http://, https://, h2c://, unix: or h2c+unix:"));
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
        target: UpstreamTarget::Tcp { host, port },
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
            ("https+unix:/run/app.sock", "TLS is not supported"),
            ("tls+unix:/run/app.sock", "TLS is not supported"),
            ("unix+https:/run/app.sock", "TLS is not supported"),
            ("unix+tls:/run/app.sock", "TLS is not supported"),
        ] {
            let e = upstream(&tok(text)).unwrap_err();
            assert!(e.message.contains(expect), "{text}: {}", e.message);
        }
        assert!(upstream(&tok("127.0.0.1:8080")).is_ok());
    }

    #[test]
    fn unix_upstreams_parse_and_normalize() {
        let a = upstream(&tok("unix:/run/app.sock")).unwrap();
        let b = upstream(&tok("unix:///run/app.sock")).unwrap();
        assert_eq!(a, UpstreamAddr::unix("/run/app.sock"));
        assert_eq!(a, b);
        assert_eq!(a.label(), "unix:/run/app.sock");
        assert_eq!(a.authority(), "unix:/run/app.sock");
        assert_eq!(a.default_probe_host(), "localhost");

        let h2a = upstream(&tok("h2c+unix:/run/grpc.sock")).unwrap();
        let h2b = upstream(&tok("h2c+unix:///run/grpc.sock")).unwrap();
        assert_eq!(h2a, h2b);
        assert_eq!(h2a.transport, Transport::Http2);
        assert_eq!(h2a.tls, None);
        assert_eq!(
            h2a.target,
            UpstreamTarget::Unix(PathBuf::from("/run/grpc.sock"))
        );
        assert_eq!(h2a.label(), "h2c+unix:/run/grpc.sock");
        assert_eq!(h2a.default_probe_host(), "localhost");

        // Spaces inside quoted paths and names containing `..` as part of a
        // filename (not a `..` segment) are allowed.
        let spaced = upstream(&tok("unix:/run/my app..sock")).unwrap();
        assert_eq!(spaced, UpstreamAddr::unix("/run/my app..sock"));

        // Exact 107 byte Linux sun_path limit succeeds.
        let max_path = format!("/{}", "a".repeat(106));
        assert_eq!(max_path.len(), 107);
        assert_eq!(
            upstream(&tok(&format!("unix:{max_path}"))).unwrap(),
            UpstreamAddr::unix(&max_path)
        );
    }

    #[test]
    fn invalid_unix_upstreams_fail_closed() {
        let too_long = format!("unix:/{}", "a".repeat(107));
        assert_eq!(too_long.len() - "unix:".len(), 108);
        let utf8_too_long = format!("unix:/run/{}", "é".repeat(52)); // 5 + 104 = 109 bytes
        for (text, expect) in [
            ("unix:", "must be absolute"),
            ("unix:app.sock", "must be absolute"),
            ("unix:./app.sock", "must be absolute"),
            ("unix:../app.sock", "must be absolute"),
            ("unix:@app", "abstract Unix sockets"),
            ("h2c+unix:@app", "abstract Unix sockets"),
            ("unix:/", "cannot end with `/`"),
            ("unix:///", "cannot end with `/`"),
            ("unix:/run/", "cannot end with `/`"),
            ("unix://", "must not carry an authority"),
            ("unix://run/app.sock", "must not carry an authority"),
            (
                "unix://localhost/run/app.sock",
                "must not carry an authority",
            ),
            ("unix://@app", "must not carry an authority"),
            ("h2c+unix://run/app.sock", "must not carry an authority"),
            ("unix:////run/app.sock", "ambiguous leading slashes"),
            ("h2c+unix:////run/app.sock", "ambiguous leading slashes"),
            ("unix:/run/../etc/app.sock", "cannot contain `..`"),
            ("unix:/run/..", "cannot contain `..`"),
            ("unix:/run/app\0.sock", "NUL or control"),
            ("unix:/run/app\n.sock", "NUL or control"),
            ("unix:/run/app\t.sock", "NUL or control"),
            ("unix:/run/app\x7f.sock", "NUL or control"),
            ("unix://run/\0bad", "NUL or control"),
            (too_long.as_str(), "107 byte Linux sun_path limit"),
            (utf8_too_long.as_str(), "107 byte Linux sun_path limit"),
        ] {
            let err = upstream(&tok(text)).unwrap_err();
            assert!(
                err.message.contains(expect),
                "expected `{expect}` for `{text}`, got: {}",
                err.message
            );
        }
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
    fn body_rates() {
        assert_eq!(rate(&tok("off")).unwrap(), None);
        assert_eq!(rate(&tok("64B/s")).unwrap(), Some(64));
        assert_eq!(rate(&tok("512B/s")).unwrap(), Some(512));
        assert_eq!(rate(&tok("1024/s")).unwrap(), Some(1024));
        assert_eq!(rate(&tok("1KiB/s")).unwrap(), Some(1024));
        assert_eq!(rate(&tok("4KB/s")).unwrap(), Some(4000));
        assert_eq!(rate(&tok("1MiB/s")).unwrap(), Some(1 << 20));
        assert_eq!(
            rate(&tok("100MiB/s")).unwrap(),
            Some(MAX_CONFIGURABLE_BODY_RATE)
        );
        for (bad, needle) in [
            ("0B/s", "between 64B/s and 100MiB/s"),
            ("10B/s", "between 64B/s and 100MiB/s"),
            ("63B/s", "between 64B/s and 100MiB/s"),
            ("101MiB/s", "between 64B/s and 100MiB/s"),
            ("1GiB/s", "between 64B/s and 100MiB/s"),
            ("1KiB", "invalid rate"),
            ("1KiB/m", "invalid rate"),
            ("1KiB/s/s", "invalid rate"),
            ("/s", "invalid rate"),
            ("-1KiB/s", "invalid rate"),
            ("+64B/s", "invalid rate"),
            ("fast", "invalid rate"),
            ("99999999999999999999GiB/s", "invalid rate"),
        ] {
            let err = rate(&tok(bad)).unwrap_err();
            assert!(err.message.contains(needle), "{bad}: {err}");
            assert_eq!(err.hint.as_deref(), Some("use a rate like 1KiB/s or off"));
        }
    }

    #[test]
    fn upstreams() {
        let u = upstream(&tok("127.0.0.1:8081")).unwrap();
        assert_eq!(u, UpstreamAddr::tcp("127.0.0.1", 8081));
        assert_eq!(
            upstream(&tok("https://api.internal")).unwrap().target,
            UpstreamTarget::Tcp {
                host: "api.internal".into(),
                port: 443,
            }
        );
        assert_eq!(
            upstream(&tok("App.Local")).unwrap(),
            UpstreamAddr::tcp("app.local", 80)
        );
        let h2c = upstream(&tok("h2c://grpc.internal:50051")).unwrap();
        assert_eq!(
            (&h2c.target, &h2c.tls, h2c.transport),
            (
                &UpstreamTarget::Tcp {
                    host: "grpc.internal".into(),
                    port: 50051,
                },
                &None,
                Transport::Http2
            )
        );
        assert_eq!(h2c.label(), "h2c://grpc.internal:50051");
        assert_eq!(
            upstream(&tok("h2c://grpc.internal")).unwrap().target,
            UpstreamTarget::Tcp {
                host: "grpc.internal".into(),
                port: 80,
            }
        );
        let v6 = upstream(&tok("[::1]:9000")).unwrap();
        assert_eq!(v6, UpstreamAddr::tcp("::1", 9000));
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
