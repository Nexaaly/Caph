//! What `caph status` reports: the running config and whether the files
//! on disk still match it, connections and their caps, certificates and the
//! ACME account, supervised tasks, upstream health, and the anomaly
//! registry. Built on request from live state; nothing here is cached.

use std::{path::Path, sync::atomic::Ordering, time::SystemTime};

use aws_lc_rs::digest;
use caph_codec::json::Value;
use caph_proxy::{Shared, runtime::Runtime};

pub fn report(shared: &Shared) -> Value {
    let runtime = shared.current();
    Value::Object(vec![
        ("pid".into(), Value::number(u64::from(std::process::id()))),
        ("version".into(), Value::string(env!("CARGO_PKG_VERSION"))),
        ("generation".into(), Value::number(runtime.generation)),
        (
            "connections".into(),
            Value::number(shared.connections.load(Ordering::Relaxed)),
        ),
        (
            "admission".into(),
            admission(shared, &runtime.config.global),
        ),
        ("config".into(), config(shared, &runtime)),
        (
            "sites".into(),
            Value::Array(
                runtime
                    .config
                    .sites
                    .iter()
                    .map(|s| Value::string(&s.name))
                    .collect(),
            ),
        ),
        (
            "certificates".into(),
            Value::Array(
                shared
                    .acme
                    .status()
                    .into_iter()
                    .map(|cert| {
                        let time = |at: Option<std::time::SystemTime>| {
                            at.map_or(Value::Null, |at| {
                                Value::string(caph_codec::time::rfc3339_millis(at))
                            })
                        };
                        let mut fields = vec![
                            ("name".into(), Value::string(cert.name)),
                            ("expires".into(), time(cert.expires)),
                            ("renew_at".into(), time(cert.renew_at)),
                            (
                                "renewal_window".into(),
                                cert.window.map_or(Value::Null, |w| {
                                    Value::Object(vec![
                                        ("start".into(), time(Some(w.start))),
                                        ("end".into(), time(Some(w.end))),
                                    ])
                                }),
                            ),
                        ];
                        if let Some(url) = cert.explanation {
                            fields.push(("renewal_explanation".into(), Value::string(url)));
                        }
                        fields.push((
                            "names".into(),
                            Value::Array(cert.names.into_iter().map(Value::string).collect()),
                        ));
                        fields.push(("method".into(), Value::string(cert.method)));
                        if cert.dormant {
                            // Served by its domain's wildcard certificate.
                            fields.push(("dormant".into(), Value::Bool(true)));
                        }
                        if let Some(dns) = cert.dns {
                            fields.push(("dns".into(), readiness_value(dns)));
                        }
                        fields.push(("failures".into(), Value::number(cert.failures)));
                        if let Some((at, message)) = cert.last_error {
                            fields.push((
                                "last_error".into(),
                                Value::Object(vec![
                                    ("at".into(), time(Some(at))),
                                    ("message".into(), Value::string(message)),
                                ]),
                            ));
                        }
                        if cert.retry_at.is_some() {
                            fields.push(("retry_at".into(), time(cert.retry_at)));
                        }
                        Value::Object(fields)
                    })
                    .collect(),
            ),
        ),
        ("acme".into(), acme(shared, &runtime.config.global)),
        (
            "log_level".into(),
            Value::string(caph_obs::log::level().as_str()),
        ),
        ("panics".into(), Value::number(caph_obs::trace::panics())),
        (
            "tasks".into(),
            Value::Array(
                caph_obs::tasks::snapshot()
                    .into_iter()
                    .map(|task| {
                        let mut fields = vec![
                            ("name".into(), Value::string(task.name)),
                            ("state".into(), Value::string(task.state.as_str())),
                            ("restarts".into(), Value::number(task.restarts)),
                            (
                                "since_heartbeat_s".into(),
                                Value::number(task.since_beat.as_secs()),
                            ),
                        ];
                        if let Some((at, message)) = task.last_crash {
                            fields.push((
                                "last_crash".into(),
                                Value::Object(vec![
                                    (
                                        "at".into(),
                                        Value::string(caph_codec::time::rfc3339_millis(at)),
                                    ),
                                    ("message".into(), Value::string(message)),
                                ]),
                            ));
                        }
                        Value::Object(fields)
                    })
                    .collect(),
            ),
        ),
        (
            "upstreams".into(),
            Value::Array(
                shared
                    .upstreams
                    .all()
                    .into_iter()
                    .map(|up| {
                        Value::Object(vec![
                            ("address".into(), Value::string(&*up.label)),
                            ("in_flight".into(), Value::number(up.in_flight())),
                            (
                                "connect_failures".into(),
                                Value::number(up.health.connect_failures()),
                            ),
                            (
                                "gateway_failures".into(),
                                Value::number(up.health.gateway_failures()),
                            ),
                            (
                                "down_for_s".into(),
                                Value::number(up.health.down_for().as_secs()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "health_checks".into(),
            Value::Array(
                shared
                    .checks
                    .all()
                    .iter()
                    .map(|c| health_check(c))
                    .collect(),
            ),
        ),
        (
            "caches".into(),
            Value::Array(
                shared
                    .caches
                    .all()
                    .into_iter()
                    .map(|(site, spec, cache)| {
                        let stats = cache.stats();
                        Value::Object(vec![
                            ("site".into(), Value::string(site)),
                            ("size".into(), Value::number(spec.size)),
                            ("max_entry".into(), Value::number(spec.max_entry)),
                            ("entries".into(), Value::number(stats.entries as u64)),
                            ("bytes".into(), Value::number(stats.bytes as u64)),
                            ("hits".into(), Value::number(stats.hits)),
                            ("misses".into(), Value::number(stats.misses)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "rate_limits".into(),
            Value::Array(
                shared
                    .rate_limits
                    .all()
                    .into_iter()
                    .map(|(site, paths, spec, limiter)| {
                        let stats = limiter.stats();
                        Value::Object(vec![
                            ("site".into(), Value::string(site)),
                            ("paths".into(), Value::string(paths.summary())),
                            ("count".into(), Value::number(spec.count)),
                            ("period_ms".into(), Value::number(spec.period_ms())),
                            ("burst".into(), Value::number(spec.burst)),
                            ("allowed".into(), Value::number(stats.allowed)),
                            ("limited".into(), Value::number(stats.limited)),
                            ("active_clients".into(), Value::number(stats.active_clients)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "certificates_at_risk".into(),
            Value::Array(
                crate::watchdog::at_risk(&shared.certs, std::time::SystemTime::now())
                    .into_iter()
                    .map(|risk| {
                        Value::Object(vec![
                            ("name".into(), Value::string(risk.name)),
                            (
                                "expires".into(),
                                Value::string(caph_codec::time::rfc3339_millis(risk.expires)),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "alerts".into(),
            crate::alerts::status(shared.current().config.global.alert.as_ref()),
        ),
        (
            "anomalies".into(),
            Value::Array(
                caph_obs::trace::anomalies()
                    .into_iter()
                    .map(|row| {
                        Value::Object(vec![
                            ("signature".into(), Value::string(row.signature)),
                            ("count".into(), Value::number(row.count)),
                            (
                                "blame".into(),
                                Value::string(if row.ours { "ours" } else { "peer" }),
                            ),
                            (
                                "last_seen".into(),
                                Value::string(caph_codec::time::rfc3339_millis(row.last)),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// Which config runs, from which files, since when, and whether the files
/// on disk say the same: a Caphfile edited without a reload, or a reload
/// that failed and left the old config running, is easy to miss.
fn config(shared: &Shared, runtime: &Runtime) -> Value {
    let time = |at: SystemTime| Value::string(caph_codec::time::rfc3339_millis(at));
    let files = runtime
        .config
        .sources
        .iter()
        .map(|source| {
            Value::Object(vec![
                ("file".into(), Value::string(&source.file)),
                (
                    "sha256".into(),
                    Value::string(sha256_hex(source.text.as_bytes())),
                ),
            ])
        })
        .collect();
    let last_reload = shared.last_reload().map_or(Value::Null, |reload| {
        let mut fields = vec![("at".into(), time(reload.at))];
        match reload.result {
            Ok(generation) => fields.push(("generation".into(), Value::number(generation))),
            Err(message) => fields.push(("error".into(), Value::string(message))),
        }
        Value::Object(fields)
    });
    Value::Object(vec![
        (
            "path".into(),
            shared
                .config_path()
                .map_or(Value::Null, |p| Value::string(p.display().to_string())),
        ),
        ("generation".into(), Value::number(runtime.generation)),
        ("loaded_at".into(), time(runtime.loaded_at)),
        ("files".into(), Value::Array(files)),
        (
            "on_disk".into(),
            shared
                .config_path()
                .map_or(Value::Null, |path| Value::string(on_disk(path, runtime))),
        ),
        ("last_reload".into(), last_reload),
        (
            "warnings".into(),
            Value::Array(runtime.warnings.iter().map(Value::string).collect()),
        ),
    ])
}

/// `unchanged`, `changed` (a reload would apply it) or `invalid: ...` (a
/// reload would be refused).
/// One active health check: its upstream, path, verdict and latest probe.
fn health_check(check: &caph_proxy::checks::Check) -> Value {
    let mut fields = vec![
        ("upstream".into(), Value::string(&*check.upstream.label)),
        ("path".into(), Value::string(&check.settings.path)),
        (
            "state".into(),
            Value::string(if check.is_up() { "up" } else { "down" }),
        ),
    ];
    if let Some(last) = check.last() {
        fields.push((
            "checked".into(),
            Value::string(caph_codec::time::rfc3339_millis(last.at)),
        ));
        fields.push(match last.result {
            Ok(status) => ("status".into(), Value::number(status)),
            Err(reason) => ("error".into(), Value::string(reason)),
        });
    }
    Value::Object(fields)
}

fn on_disk(path: &Path, runtime: &Runtime) -> String {
    match caph_config::load_file(path) {
        Ok(config) if config.sources == runtime.config.sources => "unchanged".into(),
        Ok(_) => "changed".into(),
        Err(e) => format!("invalid: {}", e.one_line()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The CA in use and the account, with the CAA record that would let only
/// this account issue.
fn acme(shared: &Shared, global: &caph_config::Global) -> Value {
    let account = shared.acme.account();
    Value::Object(vec![
        ("directory".into(), Value::string(&global.acme.directory)),
        (
            "account".into(),
            account
                .as_ref()
                .map_or(Value::Null, |a| Value::string(&a.url)),
        ),
        (
            "caa".into(),
            account
                .and_then(|a| a.caa)
                .map_or(Value::Null, Value::string),
        ),
        ("dns".into(), dns(shared, global)),
    ])
}

/// `acme_dns`: the zone, whether its listener answers, and each base with
/// its readiness and the record that points it into the zone.
fn dns(shared: &Shared, global: &caph_config::Global) -> Value {
    let Some(dns) = &global.acme.dns else {
        return Value::Null;
    };
    let listening = match &*shared.dns.lock().unwrap_or_else(|p| p.into_inner()) {
        caph_proxy::dns::Listening::On(port) => format!("port {port}"),
        caph_proxy::dns::Listening::Failed(why) => format!("not listening: {why}"),
        caph_proxy::dns::Listening::Off => "starting".into(),
    };
    let bases = shared
        .acme
        .dns_readiness()
        .into_iter()
        .map(|(base, readiness)| {
            Value::Object(vec![
                ("base".into(), Value::string(&base)),
                (
                    "record".into(),
                    Value::string(format!("_acme-challenge.{base} CNAME {base}.{}.", dns.zone)),
                ),
                ("readiness".into(), readiness_value(readiness)),
            ])
        })
        .collect();
    Value::Object(vec![
        ("zone".into(), Value::string(&dns.zone)),
        ("ns".into(), Value::string(&dns.ns)),
        ("listening".into(), Value::string(listening)),
        ("bases".into(), Value::Array(bases)),
    ])
}

fn readiness_value(readiness: caph_acme::Readiness) -> Value {
    Value::string(match readiness {
        caph_acme::Readiness::Unknown => "unknown".to_owned(),
        caph_acme::Readiness::Ready => "ready".to_owned(),
        caph_acme::Readiness::NotReady(why) => format!("not ready: {why}"),
    })
}

/// Open connections against their caps, refusals, and the heaviest
/// clients (to spot one client taking a large share).
fn admission(shared: &Shared, global: &caph_config::Global) -> Value {
    let caps = shared.admission.caps(global);
    let stats = shared.admission.stats();
    Value::Object(vec![
        ("open".into(), Value::number(stats.open)),
        ("max_connections".into(), Value::number(caps.total)),
        (
            "max_connections_per_ip".into(),
            caps.per_client.map_or(Value::Null, Value::number),
        ),
        ("clients".into(), Value::number(stats.clients)),
        (
            "refused".into(),
            Value::Object(vec![
                ("max_connections".into(), Value::number(stats.refused_total)),
                (
                    "max_connections_per_ip".into(),
                    Value::number(stats.refused_per_client),
                ),
            ]),
        ),
        (
            "top_clients".into(),
            Value::Array(
                stats
                    .top
                    .into_iter()
                    .map(|(client, open)| {
                        Value::Object(vec![
                            ("client".into(), Value::string(client.to_string())),
                            ("open".into(), Value::number(open)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
        value
            .get(name)
            .unwrap_or_else(|| panic!("no {name} in {value}"))
    }

    #[test]
    fn status_says_whether_the_caphfile_on_disk_still_matches() {
        let dir = std::env::temp_dir().join(format!("caph-status-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sites")).unwrap();
        let path = dir.join("Caphfile");
        let main = "http://a.test {\n  respond a\n}\nimport sites/*.caph\n";
        std::fs::write(&path, main).unwrap();
        std::fs::write(
            dir.join("sites/b.caph"),
            "http://b.test {\n  respond b\n}\n",
        )
        .unwrap();
        let shared = Shared::new(caph_config::load_file(&path).unwrap()).unwrap();
        shared.set_config_path(path.clone());

        let on_disk = |shared: &Shared| {
            field(&report(shared), "config")
                .get("on_disk")
                .and_then(Value::as_str)
                .unwrap()
                .to_owned()
        };
        let report_now = report(&shared);
        let config = field(&report_now, "config");
        let files = field(config, "files").as_array().unwrap();
        assert_eq!(files.len(), 2, "the main file and its import");
        assert_eq!(
            field(&files[0], "sha256").as_str(),
            Some(sha256_hex(main.as_bytes()).as_str())
        );
        assert_eq!(on_disk(&shared), "unchanged");
        assert_eq!(field(config, "last_reload"), &Value::Null);

        // An edited import, not reloaded yet.
        std::fs::write(
            dir.join("sites/b.caph"),
            "http://b.test {\n  respond B\n}\n",
        )
        .unwrap();
        assert_eq!(on_disk(&shared), "changed");
        // A broken edit: a reload would be refused, and says why.
        std::fs::write(dir.join("sites/b.caph"), "http://b.test {\n  respnd B\n}\n").unwrap();
        let state = on_disk(&shared);
        assert!(
            state.starts_with("invalid: ") && state.contains("respnd"),
            "{state}"
        );

        shared.record_reload(&Err("unknown directive `respnd`".into()));
        let report_now = report(&shared);
        let last = field(field(&report_now, "config"), "last_reload");
        assert_eq!(
            field(last, "error").as_str(),
            Some("unknown directive `respnd`")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn status_reports_rate_limits_and_updates_across_reload() {
        use caph_proxy::admission::Client;

        let config = caph_config::load_str(
            "Caphfile",
            "http://api.test {\n\
               rateLimit /login 2/m {\n\
                 burst 2\n\
               }\n\
               rateLimit 60/m\n\
               respond \"ok\"\n\
             }\n",
            &|_| None,
        )
        .unwrap();
        let shared = Shared::new(config).unwrap();
        let runtime = shared.current();
        let visitor = Client::of("198.51.100.7".parse().unwrap());
        let login = &runtime.rate_limits(0)[0];
        assert_eq!(login.check(visitor), caph_proxy::ratelimit::Decision::Allow);
        assert_eq!(login.check(visitor), caph_proxy::ratelimit::Decision::Allow);
        assert!(matches!(
            login.check(visitor),
            caph_proxy::ratelimit::Decision::Deny { .. }
        ));

        let status = report(&shared);
        let rules = field(&status, "rate_limits").as_array().unwrap();
        assert_eq!(rules.len(), 2);
        // Sorted by (site, paths): "*" then "/login".
        assert_eq!(field(&rules[0], "site").as_str(), Some("http://api.test"));
        assert_eq!(field(&rules[0], "paths").as_str(), Some("*"));
        assert_eq!(field(&rules[0], "count"), &Value::number(60u64));
        assert_eq!(field(&rules[0], "period_ms"), &Value::number(60_000u64));
        assert_eq!(field(&rules[0], "burst"), &Value::number(60u64));
        assert_eq!(field(&rules[0], "allowed"), &Value::number(0u64));
        assert_eq!(field(&rules[0], "limited"), &Value::number(0u64));
        assert_eq!(field(&rules[0], "active_clients"), &Value::number(0u64));

        assert_eq!(field(&rules[1], "site").as_str(), Some("http://api.test"));
        assert_eq!(field(&rules[1], "paths").as_str(), Some("/login"));
        assert_eq!(field(&rules[1], "count"), &Value::number(2u64));
        assert_eq!(field(&rules[1], "period_ms"), &Value::number(60_000u64));
        assert_eq!(field(&rules[1], "burst"), &Value::number(2u64));
        assert_eq!(field(&rules[1], "allowed"), &Value::number(2u64));
        assert_eq!(field(&rules[1], "limited"), &Value::number(1u64));
        assert_eq!(field(&rules[1], "active_clients"), &Value::number(1u64));

        // Reload keeping /login identical (only line numbers + second rule changed).
        let reloaded = caph_config::load_str(
            "Caphfile",
            "\n\nhttp://api.test {\n\
               rateLimit /login 2/m {\n\
                 burst 2\n\
               }\n\
               respond \"ok\"\n\
             }\n",
            &|_| None,
        )
        .unwrap();
        shared.reload(reloaded).unwrap();

        let status_after = report(&shared);
        let rules_after = field(&status_after, "rate_limits").as_array().unwrap();
        assert_eq!(rules_after.len(), 1, "removed site-wide rule pruned");
        assert_eq!(field(&rules_after[0], "paths").as_str(), Some("/login"));
        assert_eq!(field(&rules_after[0], "allowed"), &Value::number(2u64));
        assert_eq!(field(&rules_after[0], "limited"), &Value::number(1u64));
        assert_eq!(
            field(&rules_after[0], "active_clients"),
            &Value::number(1u64)
        );
    }
}
