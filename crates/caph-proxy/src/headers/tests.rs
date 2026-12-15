//! Forwarding field rules: trust boundaries, hop-by-hop removal, field
//! overrides and chain preservation. Allocation behavior has a separate
//! integration test so its counting allocator cannot affect other tests.

use super::*;
use caph_config::{Pos, Template};

fn vars() -> RequestVars<'static> {
    RequestVars {
        path: "/",
        query: None,
        host: "a.com",
        scheme: "http",
        remote_host: "203.0.113.9",
    }
}

fn op(action: HeaderAction, name: &str, value: &str) -> HeaderOp {
    HeaderOp {
        action,
        name: name.into(),
        value: Template::parse(value, &Pos::default()).unwrap(),
    }
}

fn request(trusted: bool, headers: &[(&'static [u8], &'static [u8])], rules: &Rules<'_>) -> String {
    let mut out = Vec::new();
    let hop = |name: &[u8]| {
        name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"x-secret")
    };
    write_upstream_request(
        &mut Lines(&mut out),
        &UpstreamRequest {
            method: b"GET",
            target: "/x",
            host: b"a.com:8080",
            client_ip: "203.0.113.9",
            scheme: "http",
            trusted,
            framing: Framing::None,
            websocket: false,
            websocket_key: None,
        },
        headers.iter().copied(),
        hop,
        rules,
        &vars(),
    );
    String::from_utf8(out).unwrap()
}

#[test]
fn untrusted_clients_cannot_forge_forwarding_headers() {
    let text = request(
        false,
        &[
            (b"X-Forwarded-For", b"1.2.3.4"),
            (b"X-Forwarded-Proto", b"https"),
            (b"Connection", b"x-secret"),
            (b"X-Secret", b"1"),
            (b"Accept", b"*/*"),
        ],
        &Rules::new(&[], &[]),
    );
    assert!(
        text.starts_with("GET /x HTTP/1.1\r\nHost: a.com:8080\r\n"),
        "{text}"
    );
    assert!(text.contains("X-Forwarded-For: 203.0.113.9\r\n"), "{text}");
    assert!(!text.contains("1.2.3.4"));
    assert!(text.contains("X-Forwarded-Proto: http\r\n"));
    assert!(!text.contains("X-Secret"), "Connection-named field dropped");
    assert!(text.contains("Accept: */*\r\n"));
    assert!(text.contains("Via: 1.1 caph\r\n"));
}

#[test]
fn trusted_proxies_extend_the_chain() {
    let text = request(
        true,
        &[
            (b"X-Forwarded-For", b"198.51.100.1"),
            (b"X-Forwarded-Proto", b"https"),
        ],
        &Rules::new(&[], &[]),
    );
    assert!(
        text.contains("X-Forwarded-For: 198.51.100.1, 203.0.113.9\r\n"),
        "{text}"
    );
    assert!(text.contains("X-Forwarded-Proto: https\r\n"));
}

const CLAIMS: &[(&[u8], &[u8])] = &[
    (b"Forwarded", b"for=1.2.3.4;proto=https"),
    (b"X-Real-IP", b"1.2.3.4"),
    (b"True-Client-IP", b"1.2.3.4"),
    (b"CF-Connecting-IP", b"1.2.3.4"),
    (b"X-Forwarded-Ssl", b"on"),
    (b"X-Forwarded-Port", b"443"),
    (b"X-Forwarded-Scheme", b"https"),
];

#[test]
fn untrusted_clients_cannot_claim_an_address_or_scheme() {
    // Frameworks read these as the client's address or scheme (Rack,
    // Spring's ForwardedHeaderFilter, gunicorn): from a client they are
    // forgeries, only our X-Forwarded-* describe the connection.
    let text = request(false, CLAIMS, &Rules::new(&[], &[]));
    for (name, _) in CLAIMS {
        let name = std::str::from_utf8(name).unwrap();
        assert!(
            !text.contains(&format!("{name}:")),
            "{name} forwarded: {text}"
        );
    }
    assert!(!text.contains("1.2.3.4"), "{text}");
    // A trusted proxy's claims are its own to make.
    let text = request(true, CLAIMS, &Rules::new(&[], &[]));
    assert!(text.contains("X-Real-IP: 1.2.3.4\r\n"), "{text}");
    assert!(text.contains("Forwarded: for=1.2.3.4;proto=https\r\n"));
}

#[test]
fn underscore_names_cannot_shadow_our_fields() {
    // CGI and WSGI map both `X-Forwarded-For` and `X_Forwarded_For` to
    // HTTP_X_FORWARDED_FOR; nginx drops underscore names for this reason.
    let up = [op(HeaderAction::Set, "x-tenant", "a")];
    let text = request(
        true,
        &[(b"X_Forwarded_For", b"1.2.3.4"), (b"X_Tenant", b"forged")],
        &Rules::new(&up, &[]),
    );
    assert!(
        !text.contains("1.2.3.4") && !text.contains("forged"),
        "{text}"
    );
}

#[test]
fn the_proxy_field_is_never_forwarded() {
    // httpoxy (CVE-2016-5385): CGI turns `Proxy` into HTTP_PROXY.
    let text = request(
        true,
        &[(b"Proxy", b"http://evil.test")],
        &Rules::new(&[], &[]),
    );
    assert!(!text.contains("evil.test"), "{text}");
}

#[test]
fn a_host_rule_replaces_our_host_field() {
    // Two Host fields make a compliant upstream answer 400 (RFC 9112
    // section 3.2) and let lenient ones disagree about the target.
    let up = [op(HeaderAction::Set, "Host", "internal.test")];
    let text = request(false, &[], &Rules::new(&up, &[]));
    let hosts = text
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
        .count();
    assert_eq!(hosts, 1, "{text}");
    assert!(text.contains("Host: internal.test\r\n"), "{text}");
}

#[test]
fn rules_set_add_and_remove() {
    let up = [
        op(HeaderAction::Set, "x-tenant", "a"),
        op(HeaderAction::Remove, "accept", ""),
        op(HeaderAction::Add, "x-tag", "{remote_host}"),
    ];
    let text = request(
        false,
        &[(b"X-Tenant", b"forged"), (b"Accept", b"*/*")],
        &Rules::new(&up, &[]),
    );
    assert!(
        text.contains("x-tenant: a\r\n") && !text.contains("forged"),
        "{text}"
    );
    assert!(!text.contains("Accept"));
    assert!(text.contains("x-tag: 203.0.113.9\r\n"));
}

#[test]
fn an_upstreams_alt_svc_is_not_relayed() {
    let mut out = Vec::new();
    response_fields(
        &mut Lines(&mut out),
        true,
        [(&b"Alt-Svc"[..], &b"h3=\":9443\""[..]), (b"X-Kept", b"1")].into_iter(),
        |_| false,
        &Rules::new(&[], &[]),
        &vars(),
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains("9443") && text.contains("X-Kept: 1"),
        "{text}"
    );
}

fn response(upstream: &[(&'static [u8], &'static [u8])], site: &[HeaderOp]) -> String {
    let mut out = Vec::new();
    response_fields(
        &mut Lines(&mut out),
        true,
        upstream.iter().copied(),
        |_| false,
        &Rules::new(&[], site),
        &vars(),
    );
    String::from_utf8(out).unwrap()
}

#[test]
fn a_default_rule_fills_in_a_missing_field_only() {
    let hsts = [op(
        HeaderAction::Default,
        "Strict-Transport-Security",
        "max-age=31536000",
    )];
    // Absent: ours is written.
    let text = response(&[(b"Content-Type", b"text/plain")], &hsts);
    assert!(
        text.contains("Strict-Transport-Security: max-age=31536000\r\n"),
        "{text}"
    );
    // The upstream's own value wins, and is not doubled.
    let text = response(
        &[(
            b"strict-transport-security",
            b"max-age=63072000; includeSubDomains",
        )],
        &hsts,
    );
    assert_eq!(text.matches("max-age").count(), 1, "{text}");
    assert!(
        text.contains("max-age=63072000; includeSubDomains"),
        "{text}"
    );
    // An explicit rule for the field, of any kind, replaces the default.
    for action in [HeaderAction::Set, HeaderAction::Add, HeaderAction::Remove] {
        let rules = [
            op(action, "strict-transport-security", "max-age=60"),
            hsts[0].clone(),
        ];
        let text = response(&[], &rules);
        assert!(!text.contains("31536000"), "{action:?}: {text}");
    }
    // A Set later in the chain is not undone by a default.
    let rules = [
        op(HeaderAction::Set, "x-a", "1"),
        op(HeaderAction::Default, "x-a", "2"),
    ];
    let text = response(&[], &rules);
    assert!(
        text.contains("x-a: 1\r\n") && !text.contains("x-a: 2"),
        "{text}"
    );
}

#[test]
fn site_rules_override_proxy_rules_on_responses() {
    let down = [op(HeaderAction::Set, "x-frame-options", "SAMEORIGIN")];
    let site = [op(HeaderAction::Set, "x-frame-options", "DENY")];
    let mut out = Vec::new();
    response_fields(
        &mut Lines(&mut out),
        true,
        [
            (&b"X-Frame-Options"[..], &b"ALLOWALL"[..]),
            (b"Content-Type", b"text/plain"),
            (b"Via", b"1.1 cdn"),
            (b"Connection", b"close"),
        ]
        .into_iter(),
        |name| name.eq_ignore_ascii_case(b"connection"),
        &Rules::new(&down, &site),
        &vars(),
    );
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.matches("x-frame-options").count() + text.matches("X-Frame-Options").count(),
        1,
        "{text}"
    );
    assert!(text.contains("x-frame-options: DENY\r\n"));
    assert!(text.contains("Content-Type: text/plain\r\n"));
    assert!(text.contains("Via: 1.1 cdn, 1.1 caph\r\n"));
    assert!(!text.contains("Connection"), "hop-by-hop dropped");
}

#[test]
fn stripped_client_headers_do_not_suppress_default_rules() {
    let rules = [
        op(HeaderAction::Default, "X-Secret", "guest"),
        op(HeaderAction::Default, "X-Real-IP", "default-ip"),
    ];
    let text = request(
        false,
        &[
            (b"Connection", b"x-secret"),
            (b"X-Secret", b"forged"),
            (b"X-Real-IP", b"1.2.3.4"),
        ],
        &Rules::new(&rules, &[]),
    );
    assert!(text.contains("X-Secret: guest\r\n"), "{text}");
    assert!(text.contains("X-Real-IP: default-ip\r\n"), "{text}");
    assert!(
        !text.contains("forged") && !text.contains("1.2.3.4"),
        "{text}"
    );
}

#[test]
fn default_host_rule_does_not_duplicate_generated_host() {
    let rules = [
        op(HeaderAction::Default, "Host", "fallback.internal"),
        op(HeaderAction::Default, "Via", "1.1 fallback"),
    ];
    let text = request(false, &[], &Rules::new(&rules, &[]));
    let hosts = text
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
        .count();
    assert_eq!(hosts, 1, "{text}");
    assert!(!text.contains("fallback.internal"), "{text}");
    assert!(!text.contains("1.1 fallback"), "{text}");
}

#[test]
fn untrusted_clients_cannot_send_url_or_host_override_headers() {
    let overrides: &[(&[u8], &[u8])] = &[
        (b"X-Original-URL", b"/admin"),
        (b"X-Rewrite-URL", b"/admin"),
        (b"X-Forwarded-Prefix", b"/internal"),
        (b"X-Host", b"evil.test"),
        (b"X-HTTP-Host-Override", b"evil.test"),
        (b"X-Original-Host", b"evil.test"),
    ];
    let untrusted = request(false, overrides, &Rules::new(&[], &[]));
    for (name, _) in overrides {
        let name_str = std::str::from_utf8(name).unwrap();
        assert!(
            !untrusted.contains(&format!("{name_str}:")),
            "{name_str} leaked from untrusted peer: {untrusted}"
        );
        assert!(is_stripped_client_header(name, false, false));
        assert!(!is_stripped_client_header(name, true, false));
    }
    assert!(
        !untrusted.contains("/admin")
            && !untrusted.contains("/internal")
            && !untrusted.contains("evil.test"),
        "{untrusted}"
    );
    // Trusted proxies may still pass override headers.
    let trusted = request(true, overrides, &Rules::new(&[], &[]));
    for (name, _) in overrides {
        let name_str = std::str::from_utf8(name).unwrap();
        assert!(
            trusted.contains(&format!("{name_str}:")),
            "{name_str} missing from trusted proxy: {trusted}"
        );
    }
    // Hop-by-hop, underscore, Proxy, and untrusted X-Forwarded-* are stripped.
    assert!(is_stripped_client_header(b"Accept-Language", false, true));
    assert!(is_stripped_client_header(b"X_Custom", true, false));
    assert!(is_stripped_client_header(b"Proxy", true, false));
    assert!(is_stripped_client_header(b"X-Forwarded-Host", false, false));
    assert!(!is_stripped_client_header(b"X-Forwarded-Host", true, false));
}
