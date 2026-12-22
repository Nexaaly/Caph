//! Caddy reverse_proxy options into preferred Caphfile reverseProxy
//! output. Unsupported upstream settings fail at their Caddyfile position.

use super::{ConfigError, Dir, Tok, Translator, at, placeholders, prefix, quote, unsupported};

impl Translator {
    pub(super) fn reverse_proxy(
        &mut self,
        d: &Dir,
        args: &[Tok],
        paths: &Option<Vec<String>>,
    ) -> Result<String, ConfigError> {
        if let Some(address) = args.iter().find(|address| address.text.contains(',')) {
            // Caddy's app addresses are separate arguments. A comma inside
            // one must not become several apps just because our output uses
            // comma-separated lists.
            return Err(unsupported(
                address,
                "a comma inside a Caddy upstream address",
            ));
        }
        if args.is_empty() {
            return Err(ConfigError::at(
                &d.name.pos,
                "`reverse_proxy` needs an upstream",
            ));
        }
        let mut upstreams = Vec::new();
        for a in args {
            if a.text.starts_with("https://") || a.text.contains('{') {
                return Err(unsupported(a, &format!("upstream `{}`", a.text)));
            }
            if let Some(path) = a.text.strip_prefix("unix/") {
                if !path.starts_with('/')
                    || crate::values::validate_unix_path(path, &a.pos).is_err()
                {
                    return Err(
                        unsupported(a, &format!("Unix socket upstream `{}`", a.text)).with_hint(
                            "use an absolute filesystem socket path like unix//run/app.sock",
                        ),
                    );
                }
                upstreams.push(quote(&format!("unix:{path}")));
            } else {
                upstreams.push(quote(&a.text));
            }
        }
        let mut options = Vec::new();
        let mut timeouts = Vec::new();
        let mut has_lb_policy = false;
        for o in d.block.iter().flatten() {
            let values = || o.args.iter().map(|a| a.text.as_str()).collect::<Vec<_>>();
            match o.name.text.as_str() {
                "header_up" | "header_down" => {
                    let v = values();
                    if let Some(field) = v.first().map(|n| n.trim_start_matches(['+', '-']))
                        && crate::directives::is_protocol_field(field)
                    {
                        self.notes.push(format!(
                            "{}: dropped `{} {field}`: Caph writes framing and connection fields itself",
                            at(&o.name.pos),
                            o.name.text
                        ));
                        continue;
                    }
                    if o.name.text == "header_up"
                        && v.first()
                            .is_some_and(|n| n.eq_ignore_ascii_case("X-Forwarded-For"))
                        && v.get(1).is_some_and(|x| {
                            *x == "{remote_host}" || *x == "{http.request.remote.host}"
                        })
                    {
                        self.notes.push(format!(
                            "{}: dropped `header_up X-Forwarded-For {}`: Caph already sets it to the client address",
                            at(&o.name.pos),
                            v[1]
                        ));
                        continue;
                    }
                    match o.args.as_slice() {
                        [name] => options.push(format!(
                            "{} {}",
                            crate::names::PROXY.preferred(&o.name.text),
                            quote(&name.text)
                        )),
                        [name, value] => options.push(format!(
                            "{} {} {}",
                            crate::names::PROXY.preferred(&o.name.text),
                            quote(&name.text),
                            quote(&placeholders(value)?)
                        )),
                        _ => return Err(unsupported(&o.name, "this header form")),
                    }
                }
                "lb_policy" => match values().as_slice() {
                    [p @ ("round_robin" | "random" | "first" | "least_conn")] => {
                        has_lb_policy = true;
                        options.push(format!(
                            "loadBalance {}",
                            crate::names::BALANCE.preferred(p)
                        ));
                    }
                    _ => return Err(unsupported(&o.name, "this load-balancing policy")),
                },
                "lb_retries" => options.push(format!("retry {}", values().join(" "))),
                "lb_try_duration" | "flush_interval" => self.notes.push(format!(
                    "{}: dropped `{}`: Caph retries by count and always streams immediately",
                    at(&o.name.pos),
                    o.name.text
                )),
                "transport" => {
                    if values() != ["http"] {
                        return Err(unsupported(&o.name, "this transport"));
                    }
                    for t in o.block.iter().flatten() {
                        let value = t.args.first().map(|a| a.text.clone()).unwrap_or_default();
                        match t.name.text.as_str() {
                            "dial_timeout" => timeouts.push(format!("connect {value}")),
                            "response_header_timeout" => {
                                timeouts.push(format!("responseHeader {value}"))
                            }
                            "keepalive" => timeouts.push(format!("keepAlive {value}")),
                            _ => {
                                return Err(unsupported(
                                    &t.name,
                                    &format!("transport option `{}`", t.name.text),
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(unsupported(
                        &o.name,
                        &format!("reverse_proxy option `{other}`"),
                    ));
                }
            }
        }
        if upstreams.len() >= 2 && !has_lb_policy {
            self.notes.push(format!(
                "{}: `reverse_proxy` has no `lb_policy`: Caddy defaults to random selection, while Caph defaults to `roundRobin` (taking turns); set `loadBalance` (`random`, `roundRobin`, `leastBusy`, `adaptive`, `ipHash`) if needed",
                at(&d.name.pos)
            ));
        }
        if !timeouts.is_empty() {
            options.push(format!(
                "timeouts {{\n{}        }}",
                timeouts
                    .iter()
                    .map(|t| format!("            {t}\n"))
                    .collect::<String>()
            ));
        }
        let head = format!("reverseProxy {}{}", prefix(paths), upstreams.join(", "));
        Ok(if options.is_empty() {
            head
        } else {
            format!(
                "{head} {{\n{}    }}",
                options
                    .iter()
                    .map(|o| format!("        {o}\n"))
                    .collect::<String>()
            )
        })
    }
}
