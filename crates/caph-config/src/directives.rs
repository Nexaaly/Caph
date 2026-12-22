//! Site directives: one compile function each. To add a directive, add its
//! name to [`SITE_DIRECTIVES`], a match arm in [`compile_site`], a function
//! here, and tests (see "Adding a Caphfile directive" in ARCHITECTURE.md).

use crate::{
    ConfigError,
    compile::one_arg,
    lexer::Token,
    matcher::{PathMatcher, Template},
    model::{Coding, Encode, FilesSpec, Handler, HeaderAction, HeaderOp, Route, Site, SiteTls},
    names,
    parse::{Directive, SiteBlock},
    values,
};

pub(crate) const SITE_DIRECTIVES: names::Keywords = names::SITE;

pub fn compile_site(site: &SiteBlock) -> Result<Site, ConfigError> {
    let mut routes = Vec::new();
    let mut rate_limits = Vec::new();
    let mut response_headers = Vec::new();
    let mut tls = None;
    let mut encode = None;
    let mut cache = None;
    let mut hsts = true;
    for d in &site.directives {
        match SITE_DIRECTIVES.resolve(&d.name.text) {
            "proxy" => routes.push(crate::proxy::proxy(d)?),
            "respond" => routes.push(respond(d)?),
            "rewrite" => routes.push(rewrite(d)?),
            "redirect" => routes.push(redirect(d)?),
            "header" => response_headers.extend(header(d)?),
            "rate_limit" => rate_limits.push(crate::ratelimit::rate_limit(d)?),
            "tls" => {
                if tls.is_some() {
                    return Err(ConfigError::at(
                        &d.name.pos,
                        "`tls` is set twice in this site",
                    ));
                }
                tls = Some(tls_files(d)?);
            }
            "files" => routes.push(files(d)?),
            "module" => routes.push(module(d)?),
            "encode" => {
                if encode.is_some() {
                    return Err(ConfigError::at(
                        &d.name.pos,
                        "compression is set twice in this site; use one `compress` line",
                    ));
                }
                encode = Some(self::encode(d)?);
            }
            "cache" => {
                if cache.is_some() {
                    return Err(ConfigError::at(
                        &d.name.pos,
                        "`cache` is set twice in this site",
                    ));
                }
                cache = Some(crate::cache::cache(d)?);
            }
            "hsts" => match d.args.as_slice() {
                [off] if off.text == "off" && d.block.is_none() => hsts = false,
                _ => {
                    return Err(ConfigError::at(&d.name.pos, "`hsts` only takes `off`").with_hint(
                        "HTTPS sites send `Strict-Transport-Security: max-age=31536000`; for another value use `header Strict-Transport-Security \"...\"`",
                    ));
                }
            },
            "import" => {
                return Err(ConfigError::at(
                    &d.name.pos,
                    "`import` goes at the top level of the Caphfile, outside any site",
                ));
            }
            _ => return Err(SITE_DIRECTIVES.unknown(&d.name, "directive")),
        }
    }
    Ok(Site {
        name: site.addresses[0].text.clone(),
        routes,
        rate_limits,
        response_headers,
        tls,
        tls_names: Vec::new(),
        encode,
        cache,
        hsts,
    })
}

/// `encode [zstd|br|gzip|deflate ...] [{ minimum_length <bytes> }]`, applying
/// to every response of the site. The list is the server's preference order;
/// without one, Caddy's default `zstd gzip`.
fn encode(d: &Directive) -> Result<Encode, ConfigError> {
    let mut codings = Vec::new();
    for arg in &d.args {
        let coding = Coding::parse(arg.text.as_bytes()).ok_or_else(|| {
            ConfigError::at(
                &arg.pos,
                format!("unsupported compression format `{}`", arg.text),
            )
            .with_hint("formats: zstd, br, gzip, deflate")
        })?;
        if codings.contains(&coding) {
            return Err(ConfigError::at(
                &arg.pos,
                format!("`{}` is listed twice", arg.text),
            ));
        }
        codings.push(coding);
    }
    if codings.is_empty() {
        codings = vec![Coding::Zstd, Coding::Gzip];
    }
    let mut settings = Encode {
        codings,
        minimum_length: 512,
    };
    for option in d.block.as_deref().unwrap_or_default() {
        match names::COMPRESS.resolve(&option.name.text) {
            "minimum_length" => {
                let arg = one_arg(option)?;
                settings.minimum_length = arg.text.parse().map_err(|_| {
                    ConfigError::at(&arg.pos, "minimumSize takes a number of bytes")
                })?;
            }
            _ => return Err(names::COMPRESS.unknown(&option.name, "compression option")),
        }
    }
    Ok(settings)
}

/// `tls cert.pem key.pem [fallback]`: certificate chain and private key in PEM files.
fn tls_files(d: &Directive) -> Result<SiteTls, ConfigError> {
    if d.block.is_some() {
        return Err(ConfigError::at(&d.name.pos, "`tls` does not take a block")
            .with_hint("like: tls /etc/caph/example.pem /etc/caph/example.key"));
    }
    match d.args.as_slice() {
        [cert, key] => Ok(SiteTls::Files {
            cert: cert.text.clone().into(),
            key: key.text.clone().into(),
            fallback: false,
        }),
        [cert, key, opt] if opt.text == "fallback" => Ok(SiteTls::Files {
            cert: cert.text.clone().into(),
            key: key.text.clone().into(),
            fallback: true,
        }),
        [_, _, opt] => Err(ConfigError::at(
            &opt.pos,
            format!("unknown `tls` option `{}`", opt.text),
        )
        .with_hint("the only optional third argument is `fallback`")),
        _ => Err(ConfigError::at(
            &d.name.pos,
            "`tls` takes a certificate file, a key file, and an optional `fallback`",
        )
        .with_hint("like: tls /etc/caph/example.pem /etc/caph/example.key [fallback]")),
    }
}

/// `module [paths...] <name>`: delegates matching requests to a named module handler.
fn module(d: &Directive) -> Result<Route, ConfigError> {
    if d.block.is_some() {
        return Err(
            ConfigError::at(&d.name.pos, "`module` does not take a block")
                .with_hint("like: module /api/* my_handler"),
        );
    }
    let (paths, rest) = split_paths(&d.args);
    let name = match rest {
        [name] => name,
        [] => {
            return Err(ConfigError::at(&d.name.pos, "`module` needs a module name")
                .with_hint("like: module my_handler, or module /api/* my_handler"));
        }
        [_, extra, ..] => {
            return Err(ConfigError::at(
                &extra.pos,
                "`module` takes one module name after any path patterns",
            )
            .with_hint("like: module /api/* /v2/* my_handler"));
        }
    };
    if name.text.is_empty()
        || !name
            .text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            ConfigError::at(&name.pos, format!("invalid module name `{}`", name.text))
                .with_hint("use ASCII letters, digits, underscores, or hyphens, like `my_handler`"),
        );
    }
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Module(name.text.clone()),
        pos: d.name.pos.clone(),
    })
}

/// Leading unquoted arguments that look like path patterns (`/...` or `*...`).
pub(crate) fn split_paths(args: &[Token]) -> (&[Token], &[Token]) {
    let n = args
        .iter()
        .take_while(|t| !t.quoted && (t.text.starts_with('/') || t.text.starts_with('*')))
        .count();
    args.split_at(n)
}

pub(crate) fn matcher(paths: &[Token]) -> Result<PathMatcher, ConfigError> {
    PathMatcher::parse(
        &paths
            .iter()
            .map(|t| (t.text.as_str(), &t.pos))
            .collect::<Vec<_>>(),
    )
}

/// `files [paths...] <root> [{ try ... index ... }]`: the last argument is the
/// root, since patterns and roots both start with `/`.
fn files(d: &Directive) -> Result<Route, ConfigError> {
    let Some((root, paths)) = d.args.split_last() else {
        return Err(
            ConfigError::at(&d.name.pos, "`serveFiles` needs the website folder")
                .with_hint("like: serveFiles /srv/my-website"),
        );
    };
    let path = std::path::PathBuf::from(&root.text);
    if !path.is_absolute() {
        return Err(ConfigError::at(
            &root.pos,
            "the website folder must be an absolute path starting with /",
        )
        .with_hint("like: serveFiles /srv/my-website"));
    }
    let mut spec = FilesSpec {
        root: path,
        try_files: Vec::new(),
        index: vec!["index.html".to_owned()],
    };
    for option in d.block.as_deref().unwrap_or_default() {
        match names::FILES.resolve(&option.name.text) {
            "try" => {
                if option.args.is_empty() {
                    return Err(ConfigError::at(&option.name.pos, "`try` needs candidates")
                        .with_hint("like: try {path} {path}.html {path}/index.html"));
                }
                for candidate in &option.args {
                    let text = &candidate.text;
                    let without = text.replace("{path}", "");
                    if !(text.starts_with('/') || text.starts_with("{path}"))
                        || without.contains(['{', '}'])
                        || without.split('/').any(|s| s == "..")
                    {
                        return Err(ConfigError::at(
                            &candidate.pos,
                            format!("invalid try candidate `{text}`"),
                        )
                        .with_hint(
                            "candidates start with {path} or /, and {path} is the only placeholder",
                        ));
                    }
                    spec.try_files.push(text.clone());
                }
            }
            "index" => {
                if option.args.is_empty() {
                    return Err(ConfigError::at(
                        &option.name.pos,
                        "`index` needs file names",
                    ));
                }
                spec.index = Vec::new();
                for name in &option.args {
                    if name.text.is_empty() || name.text.contains('/') || name.text == ".." {
                        return Err(ConfigError::at(
                            &name.pos,
                            format!("invalid index file name `{}`", name.text),
                        ));
                    }
                    spec.index.push(name.text.clone());
                }
            }
            _ => return Err(names::FILES.unknown(&option.name, "file-serving option")),
        }
    }
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Files(spec),
        pos: d.name.pos.clone(),
    })
}

/// `respond [paths...] <status> [body]` or `respond [paths...] <body> [status]`
fn respond(d: &Directive) -> Result<Route, ConfigError> {
    let (paths, rest) = split_paths(&d.args);
    let is_status =
        |t: &Token| !t.quoted && t.text.len() == 3 && t.text.bytes().all(|b| b.is_ascii_digit());
    let (status, body) = match rest {
        [s] if is_status(s) => (values::status(s)?, Template::literal("")),
        [s, body] if is_status(s) => (values::status(s)?, Template::parse_body(&body.text)),
        [body] => (200, Template::parse_body(&body.text)),
        [body, s] if is_status(s) => (values::status(s)?, Template::parse_body(&body.text)),
        [] => {
            return Err(ConfigError::at(
                &d.name.pos,
                "`reply` needs a message or an HTTP status code",
            )
            .with_hint("like: reply \"Hello\", or reply /api/* 404 \"Not found\""));
        }
        [_, extra, ..] => {
            return Err(
                ConfigError::at(&extra.pos, "unexpected argument to `reply`")
                    .with_hint("quote a body that contains spaces"),
            );
        }
    };
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Respond { status, body },
        pos: d.name.pos.clone(),
    })
}

/// `rewrite [paths...] <new-path>`: rewrites the request path and keeps routing.
fn rewrite(d: &Directive) -> Result<Route, ConfigError> {
    let Some((to, paths)) = d.args.split_last() else {
        return Err(ConfigError::at(&d.name.pos, "`rewrite` needs a new path")
            .with_hint("like: rewrite /login /"));
    };
    if !to.text.starts_with('/') {
        return Err(ConfigError::at(
            &to.pos,
            "a rewrite target is a path starting with /",
        ));
    }
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Rewrite {
            to: Template::parse(&to.text, &to.pos)?,
        },
        pos: d.name.pos.clone(),
    })
}

/// `redirect [paths...] <to> [permanent|temporary|<3xx>]`
fn redirect(d: &Directive) -> Result<Route, ConfigError> {
    let mut args = d.args.as_slice();
    let mut status = 302;
    if let Some((last, rest)) = args.split_last() {
        let code = match last.text.as_str() {
            "permanent" => Some(301),
            "temporary" => Some(302),
            text if text.len() == 3 && text.starts_with('3') && !last.quoted => {
                Some(values::status(last)?)
            }
            _ => None,
        };
        if let Some(code) = code {
            status = code;
            args = rest;
        }
    }
    let Some((to, paths)) = args.split_last() else {
        return Err(ConfigError::at(&d.name.pos, "`redirect` needs a target")
            .with_hint("like: redirect https://example.com{uri} permanent"));
    };
    Ok(Route {
        paths: matcher(paths)?,
        handler: Handler::Redirect {
            to: Template::parse(&to.text, &to.pos)?,
            status,
        },
        pos: d.name.pos.clone(),
    })
}

/// `header Name value`, `header +Name value`, `header -Name`, or a block of those.
fn header(d: &Directive) -> Result<Vec<HeaderOp>, ConfigError> {
    match &d.block {
        Some(lines) => lines
            .iter()
            .map(|line| {
                let mut args = vec![line.name.clone()];
                args.extend(line.args.iter().cloned());
                header_op(line, &args, HeaderDirection::Response)
            })
            .collect(),
        None => Ok(vec![header_op(d, &d.args, HeaderDirection::Response)?]),
    }
}

/// Whether a header rule applies to outgoing upstream requests (`header_up`)
/// or client-bound responses (`header` / `header_down`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderDirection {
    Request,
    Response,
}

/// Fields the protocol layer writes (message framing, RFC 9112 section 6)
/// or that only describe one connection (RFC 9110 section 7.6.1, RFC 9113
/// section 3.2). A header rule setting one would add a second copy next to
/// ours: two framings are a request-smuggling shape and a compliant peer
/// answers 400.
pub(crate) fn is_protocol_field(name: &str) -> bool {
    [
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "te",
        "trailer",
        "http2-settings",
    ]
    .iter()
    .any(|f| name.eq_ignore_ascii_case(f))
}

/// Validates a static `Host` header value (`uri-host [ ":" port ]`, RFC 9110
/// section 7.2 / RFC 3986 section 3.2), matching `caph_http::h1::head::valid_host`.
pub(crate) fn is_valid_host_header(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return false;
    }
    let (name, port) = if bytes[0] == b'[' {
        let Some(close) = bytes.iter().position(|&b| b == b']') else {
            return false;
        };
        if host[1..close].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (&bytes[..=close], &bytes[close + 1..])
    } else {
        match bytes.iter().position(|&b| b == b':') {
            Some(colon) => (&bytes[..colon], &bytes[colon..]),
            None => (bytes, &bytes[bytes.len()..]),
        }
    };
    if name.is_empty() {
        return false;
    }
    if name[0] != b'[' {
        let trimmed = name.strip_suffix(b".").unwrap_or(name);
        if trimmed.is_empty()
            || !trimmed.split(|&b| b == b'.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return false;
        }
    }
    match port {
        [] => true,
        [b':', digits @ ..] => {
            !digits.is_empty()
                && digits.len() <= 5
                && digits[0] != b'0'
                && digits.iter().all(u8::is_ascii_digit)
                && (1..=u32::from(u16::MAX)).contains(
                    &digits
                        .iter()
                        .fold(0u32, |acc, &b| acc * 10 + u32::from(b - b'0')),
                )
        }
        _ => false,
    }
}

pub(crate) fn header_op(
    d: &Directive,
    args: &[Token],
    direction: HeaderDirection,
) -> Result<HeaderOp, ConfigError> {
    let Some((name, value)) = args.split_first() else {
        return Err(ConfigError::at(
            &d.name.pos,
            "a header rule needs a field name",
        ));
    };
    let (action, field) = match name.text.as_bytes().first() {
        Some(b'-') => (HeaderAction::Remove, &name.text[1..]),
        Some(b'+') => (HeaderAction::Add, &name.text[1..]),
        Some(b'?') => (HeaderAction::Default, &name.text[1..]),
        _ => (HeaderAction::Set, name.text.as_str()),
    };
    if !values::is_token(field) {
        return Err(ConfigError::at(
            &name.pos,
            format!("invalid header name `{field}`"),
        ));
    }
    if is_protocol_field(field) {
        return Err(ConfigError::at(
            &name.pos,
            format!("`{field}` is written by Caph for each connection and message"),
        )
        .with_hint("header rules cannot set framing or connection fields; remove this rule"));
    }
    if direction == HeaderDirection::Request && field.eq_ignore_ascii_case("host") {
        // RFC 9112 section 3.2: an HTTP/1.1 request must carry exactly one Host
        // field; adding a second or removing it yields a malformed or ambiguous
        // upstream request.
        match action {
            HeaderAction::Add => {
                return Err(ConfigError::at(
                    &name.pos,
                    format!("cannot add a second `{field}` request header (RFC 9112 section 3.2)"),
                )
                .with_hint("use `Host <value>` without `+` to replace the upstream Host header"));
            }
            HeaderAction::Remove => {
                return Err(ConfigError::at(
                    &name.pos,
                    format!("cannot remove the `{field}` request header (RFC 9112 section 3.2)"),
                )
                .with_hint(
                    "HTTP/1.1 upstream requests require a Host header; use `Host <value>` to replace it",
                ));
            }
            HeaderAction::Set | HeaderAction::Default => {}
        }
    }
    let (value, value_pos) = match (action, value) {
        (HeaderAction::Remove, []) => (Template::literal(""), &name.pos),
        (HeaderAction::Remove, [extra, ..]) => {
            return Err(ConfigError::at(
                &extra.pos,
                "removing a header takes no value",
            ));
        }
        (_, [value]) => (Template::parse(&value.text, &value.pos)?, &value.pos),
        (_, []) => {
            return Err(ConfigError::at(
                &name.pos,
                format!("header `{field}` needs a value"),
            ));
        }
        (_, [_, extra, ..]) => {
            return Err(ConfigError::at(
                &extra.pos,
                "quote a header value that contains spaces",
            ));
        }
    };
    if direction == HeaderDirection::Request
        && field.eq_ignore_ascii_case("host")
        && let Some(literal) = value.as_literal()
        && !is_valid_host_header(literal)
    {
        return Err(ConfigError::at(
            value_pos,
            format!("invalid `Host` header value `{literal}` (RFC 9110 section 7.2)"),
        )
        .with_hint(
            "use a host name or IP with an optional port, like `internal.test` or `127.0.0.1:8080`",
        ));
    }
    Ok(HeaderOp {
        action,
        name: field.to_owned(),
        value,
    })
}

#[cfg(test)]
mod tests {
    use crate::{load_str, model::*};

    fn site(body: &str) -> Result<Site, crate::ConfigError> {
        let mut config = load_str(
            "Caphfile",
            &format!("http://a.com {{\n{body}\n}}\n"),
            &|_| None,
        )?;
        Ok(config.sites.remove(0))
    }

    #[test]
    fn translates_a_production_site() {
        let s = site(concat!(
            "  header {\n    X-Content-Type-Options nosniff\n    Strict-Transport-Security \"max-age=31536000\"\n  }\n",
            "  proxy /api/cvr/* /api/waitlist 127.0.0.1:8081\n",
            "  respond /api/* 404 \"Not found\"\n",
            "  rewrite /login /\n",
            "  redirect https://example.org{uri} permanent\n",
        ))
        .unwrap();
        assert_eq!(s.response_headers.len(), 2);
        assert_eq!(
            s.response_headers[1].name, "Strict-Transport-Security",
            "written case is kept"
        );
        assert_eq!(s.routes.len(), 4);
        let Handler::Proxy(p) = &s.routes[0].handler else {
            panic!("proxy")
        };
        assert_eq!(p.upstreams[0].authority(), "127.0.0.1:8081");
        assert!(s.routes[0].paths.matches(b"/api/cvr/1") && !s.routes[0].paths.matches(b"/other"));
        assert!(
            matches!(&s.routes[1].handler, Handler::Respond { status: 404, body } if body.as_literal() == Some("Not found"))
        );
        assert!(matches!(&s.routes[2].handler, Handler::Rewrite { .. }));
        assert!(matches!(
            &s.routes[3].handler,
            Handler::Redirect { status: 301, .. }
        ));
        assert!(s.routes[3].paths.is_any());
    }

    #[test]
    fn proxy_options() {
        let s = site("  proxy 10.0.0.2:8080 10.0.0.3:8080 {\n    balance least_conn\n    retry 2\n    timeout {\n      connect 2s\n    }\n    header_up X-Tenant a\n    header_down -Server\n  }").unwrap();
        let Handler::Proxy(p) = &s.routes[0].handler else {
            panic!()
        };
        assert_eq!(p.upstreams.len(), 2);
        assert_eq!(p.balance, Balance::LeastConn);
        assert_eq!(p.retries, Some(2));
        assert_eq!(p.timeouts.connect.as_secs(), 2);
        assert_eq!(p.header_down[0].action, HeaderAction::Remove);
    }

    #[test]
    fn directive_errors_are_specific() {
        let e = site("  prox 127.0.0.1:1").unwrap_err();
        assert_eq!(e.hint.as_deref(), Some("did you mean `reverseProxy`?"));
        let e = site("  proxy 127.0.0.1:1 {\n    balance fastest\n  }").unwrap_err();
        assert!(e.hint.unwrap().contains("roundRobin"));
        assert!(site("  proxy /only/paths").is_err());
        assert!(site("  respond").is_err());
        assert!(site("  respond /a 404 too many").is_err());
        assert!(site("  rewrite /a b").is_err());
        assert!(site("  header Bad:Name x").is_err());
        assert!(site("  header X-A two words").is_err());
    }

    #[test]
    fn header_rules_cannot_set_framing_or_connection_fields() {
        // A second Content-Length or Transfer-Encoding next to ours is a
        // request-smuggling shape (RFC 9112 section 6.3).
        for rule in [
            "header_up Content-Length 0",
            "header_up +Transfer-Encoding chunked",
            "header_down Connection close",
            "header_up TE trailers",
            "header_up HTTP2-Settings AAMAAABkAAQCAAAAAAIAAAAA",
            "header_down http2-settings AAAA",
        ] {
            let e = site(&format!("  proxy 10.0.0.2:8080 {{\n    {rule}\n  }}")).unwrap_err();
            assert!(
                e.message.contains("written by Caph"),
                "{rule}: {}",
                e.message
            );
        }
        let e = site("  header -Keep-Alive").unwrap_err();
        assert!(e.hint.unwrap().contains("framing or connection"));
        assert!(site("  header HTTP2-Settings AAAA").is_err());
        assert!(site("  proxy 10.0.0.2:8080 {\n    header_up Host internal.test\n  }").is_ok());
        assert!(site("  proxy 10.0.0.2:8080 {\n    header_up ?Host internal.test\n  }").is_ok());
        assert!(site("  proxy 10.0.0.2:8080 {\n    header_up Host [::1]:8080\n  }").is_ok());
        assert!(site("  proxy 10.0.0.2:8080 {\n    header_up Host {host}\n  }").is_ok());
        for bad_static_host in [
            "header_up Host \"bad host\"",
            "header_up Host user@internal.test",
            "header_up Host internal..test",
            "header_up Host internal.test..",
            "header_up Host internal.test:00443",
            "header_up Host internal.test:0",
            "header_up Host internal.test:65536",
            "header_up Host internal.test/path",
            "header_up Host [::1::2]",
            "header_up Host \"\"",
            "header_up ?Host \"bad host\"",
        ] {
            let e = site(&format!(
                "  proxy 10.0.0.2:8080 {{\n    {bad_static_host}\n  }}"
            ))
            .unwrap_err();
            assert!(
                e.message.contains("invalid `Host` header value"),
                "{bad_static_host}: {}",
                e.message
            );
        }
        for (bad_host, needle) in [
            ("header_up +Host internal.test", "cannot add a second"),
            ("header_up +host a.test", "cannot add a second"),
            ("header_up -Host", "cannot remove"),
            ("header_up -host", "cannot remove"),
        ] {
            let e = site(&format!("  proxy 10.0.0.2:8080 {{\n    {bad_host}\n  }}")).unwrap_err();
            assert!(e.message.contains(needle), "{bad_host}: {}", e.message);
        }
        // RFC 9112 section 3.2 governs request `Host`; response `header` and
        // `header_down` directives stay unrestricted for `+Host` / `-Host`.
        assert!(site("  header -Host").is_ok());
        assert!(site("  header +Host example.test").is_ok());
        assert!(
            site(
                "  proxy 10.0.0.2:8080 {\n    header_down -Host\n    header_down +Host a.test\n  }"
            )
            .is_ok()
        );
    }

    #[test]
    fn encode_forms() {
        let s = site("  encode gzip").unwrap();
        assert_eq!(
            s.encode,
            Some(Encode {
                codings: vec![Coding::Gzip],
                minimum_length: 512
            })
        );
        let s = site("  encode").unwrap();
        assert_eq!(
            s.encode.unwrap().codings,
            [Coding::Zstd, Coding::Gzip],
            "Caddy's default"
        );
        let s = site("  encode br zstd gzip deflate {\n    minimum_length 1024\n  }").unwrap();
        let encode = s.encode.unwrap();
        assert_eq!(
            encode.codings,
            [Coding::Br, Coding::Zstd, Coding::Gzip, Coding::Deflate]
        );
        assert_eq!(encode.minimum_length, 1024);
        for bad in [
            "  encode compress",
            "  encode gzip gzip",
            "  encode gzip\n  encode gzip",
            "  encode gzip {\n    level 9\n  }",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn files_forms() {
        let s = site("  files /srv/www\n  files /static/* *.css /srv/assets {\n    try {path} {path}.html {path}/index.html\n    index index.html index.htm\n  }").unwrap();
        let Handler::Files(spec) = &s.routes[0].handler else {
            panic!("expected files");
        };
        assert_eq!(spec.root, std::path::Path::new("/srv/www"));
        assert_eq!(spec.index, ["index.html"]);
        assert!(spec.try_files.is_empty());
        let Handler::Files(spec) = &s.routes[1].handler else {
            panic!("expected files");
        };
        assert_eq!(
            spec.try_files,
            ["{path}", "{path}.html", "{path}/index.html"]
        );
        assert_eq!(spec.index, ["index.html", "index.htm"]);
        assert!(s.routes[1].paths.matches(b"/static/app.js"));
        assert!(s.routes[1].paths.matches(b"/x/site.css"));
        assert!(!s.routes[1].paths.matches(b"/other"));
        for bad in [
            "  files",
            "  files relative/dir",
            "  files /srv {\n    try {uri}\n  }",
            "  files /srv {\n    try ../{path}\n  }",
            "  files /srv {\n    try {path}/../x\n  }",
            "  files /srv {\n    index ../secret\n  }",
            "  files /srv {\n    hide .git\n  }",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn respond_forms() {
        let s = site("  respond \"hello\"\n  respond /teapot \"short and stout\" 418").unwrap();
        assert!(
            matches!(&s.routes[0].handler, Handler::Respond { status: 200, body } if body.as_literal() == Some("hello"))
        );
        assert!(matches!(
            &s.routes[1].handler,
            Handler::Respond { status: 418, .. }
        ));
    }

    #[test]
    fn module_forms() {
        let s = site(
            "  module /api/* api_handler\n\
             module /health /ready *.json health-check_2\n\
             module fallback_mod\n",
        )
        .unwrap();
        assert_eq!(s.routes.len(), 3);

        assert!(matches!(&s.routes[0].handler, Handler::Module(name) if name == "api_handler"));
        assert!(s.routes[0].paths.matches(b"/api/v1"));
        assert!(!s.routes[0].paths.matches(b"/other"));

        assert!(matches!(&s.routes[1].handler, Handler::Module(name) if name == "health-check_2"));
        assert!(s.routes[1].paths.matches(b"/health"));
        assert!(s.routes[1].paths.matches(b"/ready"));
        assert!(s.routes[1].paths.matches(b"/data/item.json"));
        assert!(!s.routes[1].paths.matches(b"/health/extra"));

        assert!(matches!(&s.routes[2].handler, Handler::Module(name) if name == "fallback_mod"));
        assert!(s.routes[2].paths.is_any());

        for (line, msg_needle, hint_needle) in [
            ("  module", "needs a module name", "module my_handler"),
            (
                "  module /api/*",
                "needs a module name",
                "module my_handler",
            ),
            (
                "  module /api/* /v2/*",
                "needs a module name",
                "module my_handler",
            ),
            (
                "  module first second",
                "takes one module name",
                "module /api/* /v2/* my_handler",
            ),
            (
                "  module /api/* first second",
                "takes one module name",
                "module /api/* /v2/* my_handler",
            ),
            (
                "  module /api/* first /extra",
                "takes one module name",
                "module /api/* /v2/* my_handler",
            ),
            (
                "  module my_mod {\n  }",
                "does not take a block",
                "module /api/* my_handler",
            ),
            (
                "  module /api/* my_mod {\n    opt 1\n  }",
                "does not take a block",
                "module /api/* my_handler",
            ),
            (
                "  module \"\"",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module /api/* \"bad name\"",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module foo.bar",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module foo@bar",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module \"/api/*\"",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module \"café\"",
                "invalid module name",
                "ASCII letters, digits",
            ),
            (
                "  module /a/*/b valid_name",
                "unsupported path pattern",
                "/exact, /prefix/* or *.suffix",
            ),
        ] {
            let err = site(line).unwrap_err();
            assert!(
                err.message.contains(msg_needle),
                "expected `{msg_needle}` for `{line}`, got: {err}"
            );
            assert!(
                err.hint.as_deref().is_some_and(|h| h.contains(hint_needle)),
                "expected hint `{hint_needle}` for `{line}`, got: {err}"
            );
        }

        // Typo suggestion recommends `module`.
        let err = site("  modul my_handler").unwrap_err();
        assert_eq!(err.hint.as_deref(), Some("did you mean `module`?"));
    }

    #[test]
    fn tls_files_and_fallback_forms() {
        let cfg = load_str(
            "Caphfile",
            "a.test {\n  tls /etc/caph/a.pem /etc/caph/a.key\n}\n\
             b.test {\n  tls /etc/caph/b.pem /etc/caph/b.key fallback\n}\n",
            &|_| None,
        )
        .unwrap();
        assert_eq!(
            cfg.sites[0].tls,
            Some(SiteTls::Files {
                cert: "/etc/caph/a.pem".into(),
                key: "/etc/caph/a.key".into(),
                fallback: false,
            })
        );
        assert_eq!(
            cfg.sites[1].tls,
            Some(SiteTls::Files {
                cert: "/etc/caph/b.pem".into(),
                key: "/etc/caph/b.key".into(),
                fallback: true,
            })
        );

        for (body, msg_needle, hint_needle) in [
            ("  tls", "takes a certificate file", "fallback"),
            ("  tls only.pem", "takes a certificate file", "fallback"),
            (
                "  tls a.pem a.key default",
                "unknown `tls` option `default`",
                "`fallback`",
            ),
            (
                "  tls a.pem a.key fallback extra",
                "takes a certificate file",
                "fallback",
            ),
            (
                "  tls a.pem a.key {\n  }",
                "does not take a block",
                "tls /etc/caph/example.pem",
            ),
        ] {
            let err =
                load_str("Caphfile", &format!("a.test {{\n{body}\n}}\n"), &|_| None).unwrap_err();
            assert!(
                err.message.contains(msg_needle),
                "expected `{msg_needle}` for `{body}`, got: {err}"
            );
            assert!(
                err.hint.as_deref().is_some_and(|h| h.contains(hint_needle)),
                "expected hint `{hint_needle}` for `{body}`, got: {err}"
            );
        }
    }
}
