//! Site address validation, host routing, redirects and configuration
//! warnings. Keyword compatibility is covered separately in names/tests.rs.

use crate::{
    load_str,
    model::{Handler, HostTable, LETS_ENCRYPT, LETS_ENCRYPT_STAGING, SiteTls},
};

fn config(source: &str) -> Result<crate::Config, crate::ConfigError> {
    load_str("Caphfile", source, &|_| None)
}

#[test]
fn addresses_pick_ports_and_tls() {
    let c = config(concat!(
        "http://a.com {\n}\n",
        "b.com {\n  tls b.pem b.key\n}\n",
        ":8080 {\n}\n",
        "*.c.com {\n  tls c.pem c.key\n}\n",
        "d.com:8443 {\n  tls d.pem d.key\n}\n",
    ))
    .unwrap();
    let ports: Vec<(u16, bool)> = c.listeners.iter().map(|l| (l.port, l.tls)).collect();
    assert_eq!(
        ports,
        [(80, false), (443, true), (8080, false), (8443, true)]
    );
    let https: &HostTable = &c.listener(443).unwrap().hosts;
    assert_eq!(https.lookup("b.com"), Some(1));
    assert_eq!(https.lookup("x.c.com"), Some(3));
    assert_eq!(c.listener(8080).unwrap().hosts.any, Some(2));
    assert_eq!(c.sites[1].tls_names, ["b.com"]);
    assert_eq!(c.sites[3].tls_names, ["*.c.com"]);
}

#[test]
fn https_hosts_redirect_from_http_unless_defined_there() {
    let c = config(concat!(
        "http://a.com {\n  respond \"plain\"\n}\n",
        "a.com b.com {\n  tls x.pem x.key\n}\n",
        "e.com:8443 {\n  tls e.pem e.key\n}\n",
    ))
    .unwrap();
    let http = &c.listener(80).unwrap().hosts;
    assert_eq!(http.lookup("a.com"), Some(0), "explicit http site wins");
    let to_443 = http.lookup("b.com").unwrap();
    assert!(matches!(
        &c.sites[to_443].routes[0].handler,
        Handler::Redirect { status: 308, .. }
    ));
    let to_8443 = http.lookup("e.com").unwrap();
    assert_ne!(to_443, to_8443, "one redirect site per HTTPS port");
    let vars = crate::RequestVars {
        path: "/x",
        query: Some("y=1"),
        host: "e.com",
        scheme: "http",
        remote_host: "",
    };
    let Handler::Redirect { to, .. } = &c.sites[to_8443].routes[0].handler else {
        panic!()
    };
    assert_eq!(to.render_string(&vars), "https://e.com:8443/x?y=1");
}

#[test]
fn https_on_an_ip_address_is_refused() {
    for site in [
        "https://192.0.2.1 {\n  tls a.pem b.pem\n}\n",
        "192.0.2.1:8443 {\n  tls a.pem b.pem\n}\n",
        "127.0.0.1 {\n}\n",
    ] {
        let e = config(site).unwrap_err();
        assert!(e.message.contains("cannot work"), "{site}: {}", e.message);
    }
    assert!(
        config("http://192.0.2.1 {\n}\n").is_ok(),
        "plain HTTP is fine"
    );
    let fb =
        config("https://localhost:8443, https://127.0.0.1:8443 {\n  tls a.pem b.pem fallback\n}\n")
            .expect("HTTPS on IP address works with `tls ... fallback`");
    assert_eq!(fb.sites[0].tls_names, ["localhost", "127.0.0.1"]);
    let https = &fb.listener(8443).unwrap().hosts;
    assert_eq!(https.lookup("localhost"), Some(0));
    assert_eq!(https.lookup("127.0.0.1"), Some(0));
}

#[test]
fn tls_errors() {
    let e = config("a.com, *.b.com {\n}\n").unwrap_err();
    assert!(e.message.contains("wildcard"), "{e}");
    assert_eq!((e.pos.line, e.pos.col), (1, 8), "points at the wildcard");
    for name in ["localhost", "intranet", "app.localhost"] {
        let e = config(&format!("{name} {{\n}}\n")).unwrap_err();
        assert!(e.message.contains("cannot issue"), "{name}: {e}");
    }
    assert!(
        config("*.b.com {\n  tls b.pem b.key\n}\n").is_ok(),
        "a tls line makes any name fine"
    );
    let e = config("http://a.com {\n  tls a.pem a.key\n}\n").unwrap_err();
    assert!(e.message.contains("only applies to HTTPS"), "{e}");
    let e = config("https://:8443 {\n  tls a.pem a.key\n}\n").unwrap_err();
    assert!(e.message.contains("needs a host name"), "{e}");
    assert!(config("a.com {\n  tls only-one.pem\n}\n").is_err());
}

#[test]
fn https_sites_without_tls_get_managed_certificates() {
    let c = config("a.com www.a.com {\n}\n").unwrap();
    assert_eq!(c.sites[0].tls, Some(SiteTls::Managed));
    assert_eq!(c.sites[0].tls_names, ["a.com", "www.a.com"]);
    assert_eq!(c.global.acme.directory, LETS_ENCRYPT);
    let c = config("{\n  acme_ca letsencrypt_staging\n  acme_profile shortlived\n  acme_ca_root /etc/ca.pem\n  storage /srv/caph\n}\na.com {\n}\n").unwrap();
    assert_eq!(c.global.acme.directory, LETS_ENCRYPT_STAGING);
    assert_eq!(c.global.acme.profile.as_deref(), Some("shortlived"));
    assert_eq!(
        c.global.acme.ca_root.as_deref(),
        Some(std::path::Path::new("/etc/ca.pem"))
    );
    assert_eq!(
        c.global.acme.storage.as_deref(),
        Some(std::path::Path::new("/srv/caph"))
    );
    let c = config("{\n  acme_ca https://localhost:14000/dir\n}\na.com {\n}\n").unwrap();
    assert_eq!(c.global.acme.directory, "https://localhost:14000/dir");
    for bad in [
        "acme_ca http://insecure.test/dir",
        "acme_ca zerossl",
        "acme_profile \"short lived\"",
        "storage relative/dir",
    ] {
        assert!(
            config(&format!("{{\n  {bad}\n}}\na.com {{\n}}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn automatic_certificates_need_plain_http_for_validation() {
    // rpxy #299: a TLS site on the HTTP port silently removed the plain
    // listener that HTTP-01 validation arrives on.
    let e = config("https://a.com:80 {\n  tls a.pem a.key\n}\nb.com {\n}\n").unwrap_err();
    assert!(
        e.message.contains("`b.com` needs an automatic certificate"),
        "{e}"
    );
    assert_eq!((e.pos.line, e.pos.col), (4, 1));
    // With certificate files only, the HTTP port may go to TLS.
    let c = config("https://a.com:80 {\n  tls a.pem a.key\n}\n").unwrap();
    assert!(c.warnings.is_empty());

    let c = config("{\n  http_port 8080\n}\nb.com {\n}\n").unwrap();
    assert_eq!(c.warnings.len(), 1);
    assert!(
        c.warnings[0].message.contains("port 80"),
        "{}",
        c.warnings[0]
    );
    assert!(config("b.com {\n}\n").unwrap().warnings.is_empty());
}

#[test]
fn shadowed_routes_are_warned_about() {
    let c = config(
        "http://a.com {\n  respond /api/* \"api\"\n  respond /api/users \"users\"\n  respond /docs \"docs\"\n  respond \"any\"\n  respond /late \"late\"\n}\n",
    )
    .unwrap();
    let lines: Vec<usize> = c.warnings.iter().map(|w| w.pos.line).collect();
    assert_eq!(lines, [3, 6], "{:?}", c.warnings);
    assert!(
        c.warnings[0].message.contains("line 2"),
        "{}",
        c.warnings[0]
    );
    assert!(
        c.warnings[1].message.contains("line 5"),
        "{}",
        c.warnings[1]
    );
    // A rewrite in between may change the path: no certainty, no warning.
    let c = config(
        "http://a.com {\n  respond /old/* \"old\"\n  rewrite /x /old/a\n  respond /old/a \"a\"\n}\n",
    )
    .unwrap();
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    // A `module` route shadows later routes matching the same paths.
    let c = config("http://a.com {\n  module /api/* api_mod\n  reply /api/ping ok\n}\n").unwrap();
    assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
    assert_eq!(c.warnings[0].pos.line, 3);
}

#[test]
fn shadowed_rate_limits_are_warned_about() {
    // Specific rules before broader/catch-all produce no warnings.
    let ok = config(
        "http://a.com {\n  rateLimit /api/login 5/m\n  rateLimit /api/* 60/m\n  rateLimit 300/m\n  reply ok\n}\n",
    )
    .unwrap();
    assert!(ok.warnings.is_empty(), "{:?}", ok.warnings);

    // Catch-all before path-scoped and duplicate matchers both warn.
    let c = config(
        "http://a.com {\n  rateLimit /api/* 60/m\n  rateLimit /api/login 5/m\n  rateLimit /api/* 30/m\n  rateLimit 300/m\n  rateLimit /other 10/s\n  rateLimit 100/m\n}\n",
    )
    .unwrap();
    let lines: Vec<usize> = c.warnings.iter().map(|w| w.pos.line).collect();
    assert_eq!(lines, [3, 4, 6, 7], "{:?}", c.warnings);
    assert!(
        c.warnings[0].message.contains("line 2"),
        "{}",
        c.warnings[0]
    );
    assert!(
        c.warnings[1].message.contains("line 2"),
        "{}",
        c.warnings[1]
    );
    assert!(
        c.warnings[2].message.contains("line 5"),
        "{}",
        c.warnings[2]
    );
    assert!(
        c.warnings[3].message.contains("line 5"),
        "{}",
        c.warnings[3]
    );
}

#[test]
fn ip_address_sites_warn_that_they_listen_everywhere() {
    let c = config("http://127.0.0.1:8080 {\n  respond ok\n}\n").unwrap();
    assert_eq!(c.warnings.len(), 1);
    assert!(
        c.warnings[0]
            .message
            .contains("every interface, not only 127.0.0.1"),
        "{}",
        c.warnings[0]
    );
    assert!(
        config(":8080 {\n  respond ok\n}\n")
            .unwrap()
            .warnings
            .is_empty()
    );
}

#[test]
fn helpful_errors() {
    let e = config("{\n  admn /x\n}\n").unwrap_err();
    assert_eq!((e.pos.line, e.pos.col), (2, 3));
    assert_eq!(e.hint.as_deref(), Some("did you mean `adminSocket`?"));
    let e = config("http://a.com {\n}\nhttp://a.com {\n}\n").unwrap_err();
    assert!(e.message.contains("more than one site"), "{e}");
    let e = config("http://a.com:9000 {\n}\nb.com:9000 {\n  tls b.pem b.key\n}\n").unwrap_err();
    assert!(e.message.contains("with and without TLS"), "{e}");
    assert!(config("a.com/path {\n}\n").is_err());
    assert!(config("a*.com {\n}\n").is_err());
    assert!(config("ftp://a.com {\n}\n").is_err());
    let ok = config("http://a.com {\n  reverseProxy unix:/run/app.sock\n}\n").unwrap();
    assert!(matches!(&ok.sites[0].routes[0].handler, Handler::Proxy(_)));
    let e = config("http://a.com {\n  proxy https+unix:/run/app.sock\n}\n").unwrap_err();
    assert!(e.message.contains("TLS is not supported"), "{e}");
    assert_eq!((e.pos.line, e.pos.col), (2, 9));
}

#[test]
fn https_sites_send_hsts_by_default() {
    use crate::model::{HeaderAction, Site};
    let vars = crate::RequestVars {
        path: "/",
        query: None,
        host: "a.com",
        scheme: "https",
        remote_host: "203.0.113.9",
    };
    let hsts = |site: &Site| {
        site.response_headers
            .iter()
            .filter(|op| op.name.eq_ignore_ascii_case("strict-transport-security"))
            .map(|op| (op.action, op.value.render_string(&vars)))
            .collect::<Vec<_>>()
    };
    let c = crate::load_str(
        "Caphfile",
        "a.com {\n  respond \"a\"\n}\n\
         b.com {\n  hsts off\n}\n\
         c.com {\n  header Strict-Transport-Security \"max-age=600\"\n}\n\
         d.com, http://d.com {\n  respond \"d\"\n}\n\
         http://e.com {\n  respond \"e\"\n}\n\
         localhost {\n  tls /x.pem /x.key\n}\n",
        &|_| None,
    )
    .unwrap();
    let by_name = |name: &str| c.sites.iter().find(|s| s.name == name).unwrap();
    assert_eq!(
        hsts(by_name("a.com")),
        [(HeaderAction::Default, "max-age=31536000".to_owned())]
    );
    assert!(hsts(by_name("b.com")).is_empty(), "hsts off");
    assert_eq!(
        hsts(by_name("c.com")),
        [(HeaderAction::Set, "max-age=600".to_owned())],
        "the site's own rule replaces the default"
    );
    assert!(hsts(by_name("d.com")).is_empty(), "never over plain HTTP");
    assert!(hsts(by_name("http://e.com")).is_empty());
    assert!(hsts(by_name("localhost")).is_empty());
    assert!(
        crate::load_str("Caphfile", "a.com {\n  hsts on\n}\n", &|_| None).is_err(),
        "`hsts` only takes `off`"
    );
}

#[test]
fn rejects_duplicate_tls_fallback_on_same_port_only() {
    let dup = config(
        "https://a.test:8443 {\n  tls a.pem a.key fallback\n  respond \"a\"\n}\n\
         https://b.test:8443 {\n  tls b.pem b.key fallback\n  respond \"b\"\n}\n",
    )
    .unwrap_err();
    assert!(
        dup.message.contains("fallback TLS certificate"),
        "expected duplicate fallback error, got: {dup}"
    );

    // One site with two addresses on the same port and `fallback` is valid.
    config(
        "https://a.test:8443, https://b.test:8443 {\n  tls a.pem a.key fallback\n  respond \"ok\"\n}\n",
    )
    .unwrap();

    // Separate TLS ports may each declare their own `fallback`.
    config(
        "https://a.test:8443 {\n  tls a.pem a.key fallback\n  respond \"a\"\n}\n\
         https://b.test:8444 {\n  tls b.pem b.key fallback\n  respond \"b\"\n}\n",
    )
    .unwrap();
}
