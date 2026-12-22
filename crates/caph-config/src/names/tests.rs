//! Preferred spellings compile into the same route and global settings as
//! existing Caphfiles. Suggestions teach the preferred names; misspelled
//! names never become accepted configuration.

use super::*;

#[test]
fn all_preferred_names_are_exact_and_have_no_underscores() {
    for names in [
        &SITE,
        &GLOBAL,
        &SERVER_TIMEOUTS,
        &PROXY,
        &PROXY_TIMEOUTS,
        &BALANCE,
        &FILES,
        &COMPRESS,
        &CACHE,
        &RATE_LIMIT,
    ] {
        for (preferred, original) in names.0 {
            assert!(!preferred.contains('_'), "{preferred}");
            assert_eq!(names.resolve(preferred), *original);
            assert_eq!(names.resolve(original), *original);
        }
    }
    assert_eq!(SITE.resolve("ReverseProxy"), "ReverseProxy");
}

#[test]
fn preferred_and_original_names_build_the_same_runtime_config() {
    let original = r#"{
    admin /tmp/caph-names.sock
    access_log off
    http_port 8080
    https_port 8443
    max_connections 10000
    max_connections_per_ip 1024
    trusted_proxies 127.0.0.1
    acme_ca letsencrypt_staging
    acme_ca_root /tmp/ca.pem
    acme_profile shortlived
    storage /tmp/caph-names-state
    timeouts {
        read_header 5s
        body_idle 2s
        idle 1m
        grace 10s
        min_body_rate 4KB/s
    }
}
http://example.test:8080 {
    header X-Client "{remote_host}"
    encode gzip {
        minimum_length 128
    }
    cache 8MiB {
        max_entry 1MiB
    }
    rate_limit /api/* 60/m {
        burst 20
    }
    rate_limit 300/m
    proxy /api/* localhost:9000 localhost:9001 {
        balance least_conn
        health /health
        retry 2
        header_up X-App yes
        header_down -Server
        timeout {
            connect 2s
            response_header 10s
            keepalive 15s
            idle 30s
        }
    }
    files /srv/site {
        try {path} {path}.html
        index index.html index.htm
    }
    respond "hello"
}
"#;
    let preferred = r#"{
    adminSocket /tmp/caph-names.sock
    accessLog off
    httpPort 8080
    httpsPort 8443
    maxConnections 10000
    maxConnectionsPerClient 1024
    trustedProxies 127.0.0.1
    certificateAuthority letsEncryptStaging
    certificateAuthorityRoot /tmp/ca.pem
    certificateProfile shortlived
    storage /tmp/caph-names-state
    timeouts {
        readHeader 5s
        bodyIdle 2s
        idle 1m
        shutdownGrace 10s
        minBodyRate 4KB/s
    }
}
http://example.test:8080 {
    responseHeader X-Client "{remoteHost}"
    compress gzip {
        minimumSize 128
    }
    cache 8MiB {
        maxEntrySize 1MiB
    }
    rateLimit /api/* 60/m {
        burst 20
    }
    rateLimit 300/m
    reverseProxy /api/* localhost:9000, localhost:9001 {
        loadBalance leastBusy
        healthCheck /health
        retry 2
        requestHeader X-App yes
        responseHeader -Server
        timeouts {
            connect 2s
            responseHeader 10s
            keepAlive 15s
            idle 30s
        }
    }
    serveFiles /srv/site {
        tryFiles {path} {path}.html
        indexFiles index.html index.htm
    }
    reply "hello"
}
"#;
    let old = crate::load_str("Caphfile", original, &|_| None).unwrap();
    let new = crate::load_str("Caphfile", preferred, &|_| None).unwrap();
    assert_eq!(format!("{:?}", old.global), format!("{:?}", new.global));
    assert_eq!(format!("{:?}", old.sites), format!("{:?}", new.sites));
    assert_eq!(
        format!("{:?}", old.listeners),
        format!("{:?}", new.listeners)
    );
}

#[test]
fn typos_are_rejected_with_preferred_suggestions() {
    let error = crate::load_str(
        "Caphfile",
        "http://example.test {\n    reverseProx localhost:9000\n}\n",
        &|_| None,
    )
    .unwrap_err();
    assert_eq!(error.hint.as_deref(), Some("did you mean `reverseProxy`?"));
    let error = crate::load_str(
        "Caphfile",
        "http://example.test {\n    proxi localhost:9000\n}\n",
        &|_| None,
    )
    .unwrap_err();
    assert_eq!(error.hint.as_deref(), Some("did you mean `reverseProxy`?"));
    assert_eq!(error.pos.line, 2);
    assert_eq!(error.pos.col, 5);
    for typo in ["ratelimit 10/s", "rateLimt 10/s", "rate_limt 10/s"] {
        let error = crate::load_str(
            "Caphfile",
            &format!("http://example.test {{\n    {typo}\n}}\n"),
            &|_| None,
        )
        .unwrap_err();
        assert_eq!(
            error.hint.as_deref(),
            Some("did you mean `rateLimit`?"),
            "{typo}"
        );
    }
}

#[test]
fn mixed_compression_spellings_are_one_setting_and_literals_stay_literal() {
    assert!(
        crate::load_str(
            "G",
            "http://example.test {\n    compress gzip\n    encode zstd\n}\n",
            &|_| None
        )
        .is_err()
    );
    let c = crate::load_str("G", "http://example.test {\n    reply \"proxy, reverseProxy, max_connections\"\n    responseHeader X-Text \"header_up, responseHeader\"\n}\n", &|_| None).unwrap();
    let crate::Handler::Respond { body, .. } = &c.sites[0].routes[0].handler else {
        panic!("not a reply");
    };
    assert_eq!(
        body.as_literal(),
        Some("proxy, reverseProxy, max_connections")
    );
    assert_eq!(
        c.sites[0].response_headers[0].value.as_literal(),
        Some("header_up, responseHeader")
    );
}
