//! Caddy imports retain routing, headers, files and compression semantics
//! while emitting the preferred Caphfile spelling.

use super::*;
use crate::{Handler, HeaderAction, load_str};

#[test]
fn imports_emit_readable_names_and_preserve_literal_values() {
    let source = r#"example.com {
    encode gzip
    reverse_proxy localhost:9000 localhost:9001 {
        lb_policy least_conn
        header_up X-Note "proxy, header_up, max_connections"
    }
    respond /hello "files, encode, reverse_proxy"
}
"#;
    let translated = translate("Caddyfile", source).unwrap();
    assert!(
        translated
            .caphfile
            .contains("reverseProxy localhost:9000, localhost:9001")
    );
    assert!(translated.caphfile.contains("loadBalance leastBusy"));
    assert!(translated.caphfile.contains("compress gzip"));
    assert!(translated.caphfile.contains("requestHeader X-Note"));
    assert!(
        translated
            .caphfile
            .contains("proxy, header_up, max_connections")
    );
    assert!(translated.caphfile.contains("files, encode, reverse_proxy"));
    load_str("Caphfile", &translated.caphfile, &|_| None).unwrap();
    assert!(
        translate(
            "Caddyfile",
            "example.com {\n    reverse_proxy localhost:9000,localhost:9001\n}\n"
        )
        .is_err()
    );
}

/// A realistic multi-site production Caddyfile.
const PRODUCTION_CADDYFILE: &str = r#"{
    email {$ACME_EMAIL}
    admin localhost:2019
}

example.com {
    encode zstd gzip
    root * /srv/site/current
    @lookup path /api/lookup/* /api/company-search/* /api/company-suggestions/* /api/waitlist
    handle @lookup {
        reverse_proxy 127.0.0.1:8081 {
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /api/* {
        respond "Not found" 404
    }
    handle {
        try_files {path} {path}.html {path}/index.html
        file_server
    }
    header X-Content-Type-Options nosniff
    header Referrer-Policy strict-origin-when-cross-origin
    header Strict-Transport-Security "max-age=31536000"
    header X-Frame-Options DENY
    header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://js.stripe.com; frame-ancestors 'none'"
}

www.example.com {
    header Strict-Transport-Security "max-age=31536000"
    header X-Frame-Options DENY
    header X-Content-Type-Options nosniff
    header Referrer-Policy strict-origin-when-cross-origin
    header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'"
    redir https://example.com{uri} permanent
}

app.example.com {
    @login path /login
    rewrite @login /
    reverse_proxy 127.0.0.1:8090
}

import /etc/caddy/sites/*.caddy
"#;

#[test]
fn translates_the_production_caddyfile() {
    let t = translate("Caddyfile", PRODUCTION_CADDYFILE).unwrap();
    let env = |name: &str| (name == "ACME_EMAIL").then(|| "ops@example.com".to_owned());
    // Imports need the real directory; compile without that line.
    let caphfile = t
        .caphfile
        .lines()
        .filter(|l| !l.starts_with("import "))
        .collect::<Vec<_>>()
        .join("\n");
    let config =
        load_str("Caphfile", &caphfile, &env).unwrap_or_else(|e| panic!("{e}\n{caphfile}"));
    assert_eq!(config.global.email.as_deref(), Some("ops@example.com"));
    assert!(
        config.warnings.is_empty(),
        "the translation has no dead routes: {:?}\n{caphfile}",
        config.warnings
    );

    let site = &config.sites[0];
    assert_eq!(site.name, "example.com");
    assert_eq!(
        site.encode.as_ref().map(|e| e.codings.clone()),
        Some(vec![Coding::Zstd, Coding::Gzip]),
        "zstd and gzip both carry over, in Caddy's order"
    );
    assert_eq!(site.response_headers.len(), 5);
    assert!(matches!(&site.routes[0].handler, Handler::Proxy(_)));
    assert!(site.routes[0].paths.matches(b"/api/lookup/123"));
    assert!(matches!(
        &site.routes[1].handler,
        Handler::Respond { status: 404, .. }
    ));
    assert!(site.routes[1].paths.matches(b"/api/other"));
    let Handler::Files(files) = &site.routes[2].handler else {
        panic!("expected files: {caphfile}");
    };
    assert_eq!(files.root, std::path::Path::new("/srv/site/current"));
    assert_eq!(
        files.try_files,
        ["{path}", "{path}.html", "{path}/index.html"]
    );

    let www = &config.sites[1];
    assert!(matches!(
        &www.routes[0].handler,
        Handler::Redirect { status: 301, .. }
    ));
    let app = &config.sites[2];
    assert!(matches!(&app.routes[0].handler, Handler::Rewrite { .. }));
    assert!(matches!(&app.routes[1].handler, Handler::Proxy(_)));

    assert!(t.caphfile.contains("import /etc/caddy/sites/*.caph"));
    let notes = t.notes.join("\n");
    for expected in ["admin", "X-Forwarded-For", "import"] {
        assert!(notes.contains(expected), "note about {expected}: {notes}");
    }
}

#[test]
fn translates_header_defaults() {
    let t = translate(
        "c.caddy",
        "a.com {\n  header ?Cache-Control \"max-age=60\"\n}\n",
    )
    .unwrap();
    let config = load_str("Caphfile", &t.caphfile, &|_| None)
        .unwrap_or_else(|e| panic!("{e}\n{}", t.caphfile));
    let op = &config.sites[0].response_headers[0];
    assert_eq!(
        (op.action, op.name.as_str()),
        (HeaderAction::Default, "Cache-Control")
    );
}

#[test]
fn translates_a_company_file_and_snippets() {
    let t = translate(
            "c.caddy",
            "(secure) {\n  header X-Frame-Options DENY\n}\nc-1.example.com {\n  import secure\n  reverse_proxy 127.0.0.1:18080 {\n    lb_policy least_conn\n    transport http {\n      dial_timeout 2s\n    }\n  }\n}\n",
        )
        .unwrap();
    let config = load_str("Caphfile", &t.caphfile, &|_| None)
        .unwrap_or_else(|e| panic!("{e}\n{}", t.caphfile));
    let site = &config.sites[0];
    let names: Vec<&str> = site
        .response_headers
        .iter()
        .map(|op| op.name.as_str())
        .collect();
    // The snippet's field, then the HTTPS site's default HSTS.
    assert_eq!(names, ["X-Frame-Options", "Strict-Transport-Security"]);
    let Handler::Proxy(spec) = &site.routes[0].handler else {
        panic!("expected proxy");
    };
    assert_eq!(spec.timeouts.connect.as_secs(), 2);
}

#[test]
fn protocol_field_rules_are_dropped_with_a_note() {
    let t = translate(
            "Caddyfile",
            "a.com {\n  reverse_proxy 127.0.0.1:8080 {\n    header_up Connection upgrade\n    header_up X-Tenant a\n  }\n}\n",
        )
        .unwrap();
    load_str("Caphfile", &t.caphfile, &|_| None).unwrap_or_else(|e| panic!("{e}\n{}", t.caphfile));
    let mut rules = t
        .caphfile
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'));
    assert!(!rules.any(|l| l.contains("Connection")), "{}", t.caphfile);
    assert!(t.caphfile.contains("X-Tenant"));
    assert!(
        t.notes
            .iter()
            .any(|n| n.contains("dropped `header_up Connection`")),
        "{:?}",
        t.notes
    );
}

#[test]
fn encode_block_formats_keep_the_format_not_the_level() {
    let t = translate(
        "Caddyfile",
        "a.com {\n  encode {\n    gzip 6\n    zstd\n    minimum_length 256\n  }\n  respond ok\n}\n",
    )
    .unwrap();
    let config = load_str("Caphfile", &t.caphfile, &|_| None)
        .unwrap_or_else(|e| panic!("{e}\n{}", t.caphfile));
    let encode = config.sites[0].encode.clone().unwrap();
    assert_eq!(encode.codings, [Coding::Gzip, Coding::Zstd]);
    assert_eq!(encode.minimum_length, 256);
    assert!(
        t.notes
            .iter()
            .any(|n| n.contains("gzip") && n.contains("level"))
    );
    let t = translate("Caddyfile", "a.com {\n  encode\n  respond ok\n}\n").unwrap();
    let config = load_str("Caphfile", &t.caphfile, &|_| None).unwrap();
    assert_eq!(
        config.sites[0].encode.clone().unwrap().codings,
        [Coding::Zstd, Coding::Gzip]
    );
}

#[test]
fn refuses_what_it_cannot_translate_with_a_position() {
    for (source, what) in [
        ("a.com {\n  php_fastcgi localhost:9000\n}\n", "php_fastcgi"),
        ("a.com {\n  @m method POST\n  respond @m 405\n}\n", "method"),
        ("a.com {\n  reverse_proxy https://b.com\n}\n", "upstream"),
        ("a.com {\n  file_server browse\n}\n", "browse"),
        (
            "a.com {\n  redir https://b.com{path}{args[0]}\n}\n",
            "placeholder",
        ),
        ("{\n  servers {\n  }\n}\n", "servers"),
    ] {
        let err = translate("Caddyfile", source)
            .err()
            .unwrap_or_else(|| panic!("{source}"));
        assert!(err.message.contains(what), "{what}: {err}");
        assert!(err.pos.line >= 1);
    }
}

#[test]
fn translates_valid_unix_upstreams_and_rejects_relative_or_abstract_ones() {
    let translated = translate(
        "Caddyfile",
        "example.com {\n    reverse_proxy unix//run/app.sock unix//var/run/api.sock\n}\n",
    )
    .unwrap();
    assert!(
        translated
            .caphfile
            .contains("reverseProxy unix:/run/app.sock, unix:/var/run/api.sock"),
        "{}",
        translated.caphfile
    );
    let config = load_str("Caphfile", &translated.caphfile, &|_| None)
        .unwrap_or_else(|e| panic!("{e}\n{}", translated.caphfile));
    let Handler::Proxy(spec) = &config.sites[0].routes[0].handler else {
        panic!("expected proxy");
    };
    assert_eq!(
        spec.upstreams,
        [
            crate::UpstreamAddr::unix("/run/app.sock"),
            crate::UpstreamAddr::unix("/var/run/api.sock"),
        ]
    );

    // Quoted socket path with space translates and round-trips through load_str.
    let spaced = translate(
        "Caddyfile",
        "example.com {\n    reverse_proxy \"unix//run/my app.sock\"\n}\n",
    )
    .unwrap();
    let config = load_str("Caphfile", &spaced.caphfile, &|_| None)
        .unwrap_or_else(|e| panic!("{e}\n{}", spaced.caphfile));
    let Handler::Proxy(spec) = &config.sites[0].routes[0].handler else {
        panic!("expected proxy");
    };
    assert_eq!(
        spec.upstreams,
        [crate::UpstreamAddr::unix("/run/my app.sock")]
    );

    let too_long = format!("unix//{}", "a".repeat(107));
    for bad in [
        "unix/relative.sock",
        "unix/./relative.sock",
        "unix/@abstract",
        "unix/",
        "unix//",
        "unix//run/",
        "unix///run/app.sock",
        "unix//run/../etc/app.sock",
        "unix//run/{host}.sock",
        too_long.as_str(),
    ] {
        let err = translate(
            "Caddyfile",
            &format!("example.com {{\n    reverse_proxy {bad}\n}}\n"),
        )
        .err()
        .unwrap_or_else(|| panic!("expected rejection for {bad}"));
        assert_eq!(err.pos.line, 2, "{bad}: {err}");
        assert_eq!(err.pos.col, 19, "{bad}: {err}");
    }
}

#[test]
fn multi_upstream_reverse_proxy_notes_default_load_balance_difference() {
    // 2+ upstreams without explicit lb_policy emit a translation note.
    for source in [
        "example.com {\n    reverse_proxy localhost:9000 localhost:9001\n}\n",
        "example.com {\n    reverse_proxy localhost:9000 localhost:9001 localhost:9002 {\n        header_up X-Env prod\n    }\n}\n",
    ] {
        let translated = translate("Caddyfile", source).unwrap();
        assert_eq!(translated.notes.len(), 1, "{:?}", translated.notes);
        let note = &translated.notes[0];
        assert!(note.starts_with("Caddyfile:2:"), "{note}");
        assert!(note.contains("random"), "{note}");
        assert!(note.contains("roundRobin"), "{note}");
        assert!(note.contains("loadBalance"), "{note}");
        assert!(
            translated.caphfile.contains(&format!("# note: {note}\n")),
            "{}",
            translated.caphfile
        );
        load_str("Caphfile", &translated.caphfile, &|_| None)
            .unwrap_or_else(|e| panic!("{e}\n{}", translated.caphfile));
    }

    // Single upstream emits no load balancing note.
    for source in [
        "example.com {\n    reverse_proxy localhost:9000\n}\n",
        "example.com {\n    reverse_proxy localhost:9000 {\n        header_up X-Env prod\n    }\n}\n",
    ] {
        let translated = translate("Caddyfile", source).unwrap();
        assert!(translated.notes.is_empty(), "{:?}", translated.notes);
    }

    // 2+ upstreams with any explicit lb_policy emit no default difference note.
    for policy in ["round_robin", "random", "first", "least_conn"] {
        let source = format!(
            "example.com {{\n    reverse_proxy localhost:9000 localhost:9001 {{\n        lb_policy {policy}\n    }}\n}}\n"
        );
        let translated = translate("Caddyfile", &source).unwrap();
        assert!(
            translated.notes.is_empty(),
            "{policy}: {:?}",
            translated.notes
        );
        load_str("Caphfile", &translated.caphfile, &|_| None)
            .unwrap_or_else(|e| panic!("{policy}: {e}\n{}", translated.caphfile));
    }
}

#[test]
fn quotes_only_when_needed() {
    assert_eq!(quote("nosniff"), "nosniff");
    assert_eq!(quote("max-age=1; x"), "\"max-age=1; x\"");
    assert_eq!(quote("say \"hi\""), "\"say \\\"hi\\\"\"");
    assert_eq!(quote(""), "\"\"");
}
