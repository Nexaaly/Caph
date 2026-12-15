//! Named shared-cache regression tests using an injected wall clock.

use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn at(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(s)
}
fn request<'a>(
    method: &'a [u8],
    target: &'a [u8],
    headers: &'a [(&'a [u8], &'a [u8])],
    now: u64,
) -> Request<'a> {
    Request {
        method,
        scheme: b"https",
        authority: b"example.test",
        target,
        headers,
        now: at(now),
    }
}
fn head<'a>(status: u16, headers: &'a [(&'a [u8], &'a [u8])], at_time: u64) -> ResponseHead<'a> {
    ResponseHead {
        status,
        headers,
        request_time: at(at_time),
        response_time: at(at_time),
    }
}
fn fill(cache: &Cache, req: &Request<'_>, head: &ResponseHead<'_>, body: &[u8]) -> bool {
    let Lookup::Fill(guard) = cache.lookup(req) else {
        panic!("expected fill")
    };
    let Some(mut writer) = guard.begin(req, head) else {
        return false;
    };
    assert!(writer.push(body));
    writer.finish()
}
fn hit(cache: &Cache, req: &Request<'_>) -> Served {
    let Lookup::Hit(h) = cache.lookup(req) else {
        panic!("expected hit")
    };
    h
}
fn field<'a>(fields: &'a [Header], name: &[u8]) -> &'a [u8] {
    fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .unwrap()
        .1
        .as_slice()
}

#[test]
fn get_head_and_range_rules() {
    let cache = Cache::new(32_768, 8_192, 1);
    let h = head(200, &[(b"cache-control", b"public, max-age=60")], 100);
    let get = request(b"GET", b"/a?q=1", &[], 100);
    assert!(fill(&cache, &get, &h, b"body"));
    assert_eq!(
        &*hit(&cache, &request(b"HEAD", b"/a?q=1", &[], 101))
            .entry
            .body[0],
        b"body"
    );
    assert!(matches!(
        cache.lookup(&request(b"POST", b"/a?q=1", &[], 101)),
        Lookup::Bypass
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/a?q=1",
            &[(b"range", b"bytes=0-1")],
            101
        )),
        Lookup::Bypass
    ));
    let partial = head(206, &[(b"cache-control", b"public, max-age=60")], 100);
    assert!(!fill(
        &cache,
        &request(b"GET", b"/partial", &[], 100),
        &partial,
        b"x"
    ));
}

#[test]
fn no_store_private_and_set_cookie_never_store() {
    let cache = Cache::new(32_768, 8_192, 1);
    for (i, headers) in [
        vec![(
            b"cache-control".as_slice(),
            b"no-store, max-age=60".as_slice(),
        )],
        vec![(
            b"cache-control".as_slice(),
            b"private, max-age=60".as_slice(),
        )],
        vec![
            (
                b"cache-control".as_slice(),
                b"public, max-age=60".as_slice(),
            ),
            (b"set-cookie", b"sid=secret"),
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let target = format!("/{i}");
        assert!(!fill(
            &cache,
            &request(b"GET", target.as_bytes(), &[], 100),
            &head(200, &headers, 100),
            b"x"
        ));
    }
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/request",
            &[(b"cache-control", b"no-store")],
            100
        )),
        Lookup::Bypass
    ));
}

#[test]
fn response_no_cache_is_stored_but_requires_validation() {
    let cache = Cache::new(32_768, 8_192, 1);
    let req = request(b"GET", b"/a", &[], 100);
    assert!(fill(
        &cache,
        &req,
        &head(
            200,
            &[
                (b"cache-control", b"no-cache, max-age=60"),
                (b"etag", b"\"v1\"")
            ],
            100
        ),
        b"x"
    ));
    let Lookup::Stale(s, _) = cache.lookup(&req) else {
        panic!("requires validation")
    };
    assert_eq!(
        s.conditional.if_none_match.as_deref(),
        Some(b"\"v1\"".as_slice())
    );
    assert!(!s.serve_while_revalidating);
}

#[test]
fn cookie_requests_share_only_explicitly_public_responses() {
    // An app personalising by session cookie that forgot `private`: user A's
    // page must not reach user B.
    let cache = Cache::new(32_768, 8_192, 1);
    let a = [(b"cookie".as_slice(), b"session=alice".as_slice())];
    let b = [(b"cookie".as_slice(), b"session=bob".as_slice())];
    let personal = head(200, &[(b"cache-control", b"max-age=60")], 100);
    assert!(!fill(
        &cache,
        &request(b"GET", b"/account", &a, 100),
        &personal,
        b"alice's page"
    ));
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/account", &b, 101)),
        Lookup::Fill(_)
    ));
    // An asset the origin marked public stays shared, cookies or not.
    let public = head(200, &[(b"cache-control", b"public, max-age=60")], 100);
    assert!(fill(
        &cache,
        &request(b"GET", b"/app.css", &a, 100),
        &public,
        b"css"
    ));
    let _ = hit(&cache, &request(b"GET", b"/app.css", &b, 101));
    // An entry stored without cookies is not served to a cookie request
    // unless it was explicitly shared.
    assert!(fill(
        &cache,
        &request(b"GET", b"/page", &[], 100),
        &personal,
        b"anonymous"
    ));
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/page", &a, 101)),
        Lookup::Hit(_)
    ));
    let _ = hit(&cache, &request(b"GET", b"/page", &[], 101));
}

#[test]
fn authorization_requires_explicit_shared_permission() {
    let cache = Cache::new(32_768, 8_192, 1);
    let auth = [(b"authorization".as_slice(), b"Bearer x".as_slice())];
    let req = request(b"GET", b"/auth", &auth, 100);
    assert!(!fill(
        &cache,
        &req,
        &head(200, &[(b"cache-control", b"max-age=60")], 100),
        b"x"
    ));
    for (i, directive) in [
        b"public, max-age=60".as_slice(),
        b"s-maxage=60",
        b"must-revalidate, max-age=60",
    ]
    .iter()
    .enumerate()
    {
        let target = format!("/allowed{i}");
        let r = request(b"GET", target.as_bytes(), &auth, 100);
        assert!(fill(
            &cache,
            &r,
            &head(200, &[(b"cache-control", directive)], 100),
            b"x"
        ));
        let _ = hit(&cache, &r);
    }
    let anon = request(b"GET", b"/anon", &[], 100);
    assert!(fill(
        &cache,
        &anon,
        &head(200, &[(b"cache-control", b"max-age=60")], 100),
        b"x"
    ));
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/anon", &auth, 101)),
        Lookup::Hit(_)
    ));
}

#[test]
fn freshness_precedence_expires_and_heuristic() {
    let cache = Cache::new(65_536, 8_192, 1);
    let h = head(
        200,
        &[
            (b"cache-control", b"max-age=200, s-maxage=10"),
            (b"expires", b"0"),
        ],
        100,
    );
    assert!(fill(
        &cache,
        &request(b"GET", b"/priority", &[], 100),
        &h,
        b"x"
    ));
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/priority", &[], 111)),
        Lookup::Stale(..)
    ));
    assert!(fill(
        &cache,
        &request(b"GET", b"/expires", &[], 100),
        &head(200, &[(b"expires", b"0")], 100),
        b"x"
    ));
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/expires", &[], 100)),
        Lookup::Stale(..)
    ));
    let lm = caph_codec::time::http_date(at(0));
    let headers = [(b"last-modified".as_slice(), lm.as_bytes())];
    assert!(fill(
        &cache,
        &request(b"GET", b"/heuristic?q=1", &[], 100_000),
        &head(200, &headers, 100_000),
        b"x"
    ));
    assert_eq!(
        hit(&cache, &request(b"GET", b"/heuristic?q=1", &[], 100_100))
            .entry
            .lifetime,
        10_000
    );
}

#[test]
fn request_directives_and_only_if_cached() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(200, &[(b"cache-control", b"max-age=10")], 100),
        b"x"
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/x",
            &[(b"cache-control", b"no-cache")],
            101
        )),
        Lookup::Stale(..)
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/x",
            &[(b"cache-control", b"max-age=0")],
            101
        )),
        Lookup::Stale(..)
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/x",
            &[(b"cache-control", b"min-fresh=10")],
            101
        )),
        Lookup::Stale(..)
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/x",
            &[(b"cache-control", b"max-stale=2")],
            112
        )),
        Lookup::Hit(_)
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/missing",
            &[(b"cache-control", b"only-if-cached")],
            100
        )),
        Lookup::OnlyIfCached
    ));
    assert!(matches!(
        cache.lookup(&request(
            b"GET",
            b"/x",
            &[(b"cache-control", b"only-if-cached")],
            112
        )),
        Lookup::OnlyIfCached
    ));
}

#[test]
fn stale_while_revalidate_and_stale_if_error_windows() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[(
                b"cache-control",
                b"max-age=10, stale-while-revalidate=20, stale-if-error=30"
            )],
            100
        ),
        b"x"
    ));
    let Lookup::Stale(s, _) = cache.lookup(&request(b"GET", b"/x", &[], 125)) else {
        panic!()
    };
    assert!(s.serve_while_revalidating);
    assert!(s.may_serve_on_error);
    let Lookup::Stale(s, _) = cache.lookup(&request(b"GET", b"/x", &[], 135)) else {
        panic!()
    };
    assert!(!s.serve_while_revalidating);
    assert!(s.may_serve_on_error);
    let Lookup::Stale(s, _) = cache.lookup(&request(b"GET", b"/x", &[], 141)) else {
        panic!()
    };
    assert!(!s.may_serve_on_error);
}

#[test]
fn must_revalidate_proxy_revalidate_and_s_maxage_forbid_stale() {
    for (i, cc) in [
        b"must-revalidate".as_slice(),
        b"proxy-revalidate",
        b"s-maxage=10",
    ]
    .iter()
    .enumerate()
    {
        let cache = Cache::new(32_768, 8_192, 1);
        let target = format!("/{i}");
        let directive = [
            b"max-age=10, stale-while-revalidate=30, stale-if-error=30, ".as_slice(),
            *cc,
        ]
        .concat();
        assert!(fill(
            &cache,
            &request(b"GET", target.as_bytes(), &[], 100),
            &head(200, &[(b"cache-control", &directive)], 100),
            b"x"
        ));
        let Lookup::Stale(s, _) = cache.lookup(&request(
            b"GET",
            target.as_bytes(),
            &[(b"cache-control", b"max-stale=30")],
            111,
        )) else {
            panic!()
        };
        assert!(!s.serve_while_revalidating && !s.may_serve_on_error);
    }
}

#[test]
fn clock_skew_age_and_cache_status() {
    let cache = Cache::new(32_768, 8_192, 1);
    let date = caph_codec::time::http_date(at(90));
    let headers = [
        (b"date".as_slice(), date.as_bytes()),
        (b"age", b"7"),
        (b"cache-control", b"max-age=100"),
        (b"cache-status", b"Origin; hit"),
    ];
    let mut h = head(200, &headers, 100);
    h.request_time = at(95);
    assert!(fill(&cache, &request(b"GET", b"/x", &[], 100), &h, b"x"));
    let served = hit(&cache, &request(b"GET", b"/x", &[], 103));
    let headers = served.headers();
    assert_eq!(field(&headers, b"age"), b"15");
    // Our member is a line of its own after the origin's (RFC 9110 section
    // 5.3), so the combined list reads in origin-to-user order.
    let statuses: Vec<&[u8]> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"cache-status"))
        .map(|(_, v)| v.as_slice())
        .collect();
    assert_eq!(
        statuses.join(b", ".as_slice()),
        b"Origin; hit, Caph; hit; ttl=85"
    );
    assert_eq!(
        Status::Stored.member(None).as_bytes(),
        b"Caph; fwd=uri-miss; stored"
    );
    assert_eq!(
        Status::Collapsed.member(Some(i64::MIN)).as_bytes(),
        b"Caph; fwd=uri-miss; collapsed; ttl=-9223372036854775808"
    );
    assert_eq!(
        Status::Collapsed.member(None).as_bytes(),
        b"Caph; fwd=uri-miss; collapsed"
    );
}

#[test]
fn vary_variants_and_star() {
    let cache = Cache::new(32_768, 8_192, 1);
    let en = [(b"accept-language".as_slice(), b" en ".as_slice())];
    let fr = [(b"accept-language".as_slice(), b"fr".as_slice())];
    let h = head(
        200,
        &[
            (b"cache-control", b"max-age=60"),
            (b"vary", b"Accept-Language"),
        ],
        100,
    );
    assert!(fill(
        &cache,
        &request(b"GET", b"/x", &en, 100),
        &h,
        b"English"
    ));
    assert!(fill(
        &cache,
        &request(b"GET", b"/x", &fr, 100),
        &h,
        b"French"
    ));
    assert_eq!(
        &*hit(
            &cache,
            &request(b"GET", b"/x", &[(b"accept-language", b"en")], 101)
        )
        .entry
        .body[0],
        b"English"
    );
    assert_eq!(
        &*hit(&cache, &request(b"GET", b"/x", &fr, 101)).entry.body[0],
        b"French"
    );
    assert!(!fill(
        &cache,
        &request(b"GET", b"/star", &[], 100),
        &head(
            200,
            &[(b"cache-control", b"max-age=60"), (b"vary", b"*")],
            100
        ),
        b"x"
    ));
}

#[test]
fn revalidation_304_updates_freshness_and_client_condition() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[(b"cache-control", b"max-age=1"), (b"etag", b"\"a\"")],
            100
        ),
        b"body"
    ));
    let Lookup::Stale(stale, _) = cache.lookup(&request(b"GET", b"/x", &[], 102)) else {
        panic!()
    };
    let client_headers = [(b"if-none-match".as_slice(), b"\"a\"".as_slice())];
    let refreshed = cache
        .refresh_304(
            &request(b"GET", b"/x", &client_headers, 102),
            &stale.entry,
            &head(
                304,
                &[(b"cache-control", b"max-age=60"), (b"etag", b"\"a\"")],
                102,
            ),
        )
        .unwrap();
    assert_eq!(refreshed.status_code(), 304);
    assert_eq!(&*refreshed.entry.body[0], b"body");
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/x", &[], 103)),
        Lookup::Hit(_)
    ));
}

#[test]
fn multiple_matching_variants_choose_most_recent_date() {
    let cache = Cache::new(32_768, 8_192, 1);
    let new_date = caph_codec::time::http_date(at(200));
    let old_date = caph_codec::time::http_date(at(100));
    let general = [
        (b"cache-control".as_slice(), b"max-age=1000".as_slice()),
        (b"date", old_date.as_bytes()),
    ];
    let specific = [
        (b"cache-control".as_slice(), b"max-age=1000".as_slice()),
        (b"date", new_date.as_bytes()),
        (b"vary", b"accept-language"),
    ];
    let en = [(b"accept-language".as_slice(), b"en".as_slice())];
    assert!(fill(
        &cache,
        &request(b"GET", b"/x", &en, 200),
        &head(200, &specific, 200),
        b"new"
    ));
    assert!(fill(
        &cache,
        &request(b"GET", b"/x", &[], 201),
        &head(200, &general, 201),
        b"old"
    ));
    assert_eq!(
        &*hit(&cache, &request(b"GET", b"/x", &en, 202)).entry.body[0],
        b"new"
    );
}

#[test]
fn refresh_304_preserves_multiline_cache_control_and_rejects_vary_star() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/multi", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[(b"cache-control", b"max-age=1"), (b"etag", b"\"v1\"")],
            100
        ),
        b"body"
    ));
    let Lookup::Stale(stale, _) = cache.lookup(&request(b"GET", b"/multi", &[], 102)) else {
        panic!("expected stale")
    };
    let refreshed = cache
        .refresh_304(
            &request(b"GET", b"/multi", &[], 102),
            &stale.entry,
            &head(
                304,
                &[
                    (b"etag", b"\"v1\""),
                    (b"cache-control", b"no-cache"),
                    (b"cache-control", b"max-age=3600"),
                ],
                102,
            ),
        )
        .expect("304 with no-cache stays stored and refreshes");
    // Both Cache-Control lines survived; the next lookup must still revalidate.
    let cc_count = refreshed
        .headers()
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"cache-control"))
        .count();
    assert_eq!(cc_count, 2);
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/multi", &[], 103)),
        Lookup::Stale(..)
    ));

    // Multi-line Vary with `*` on a 304 must fail closed and refuse to store.
    let Lookup::Stale(stale2, _) = cache.lookup(&request(b"GET", b"/multi", &[], 103)) else {
        panic!("expected stale")
    };
    assert!(
        cache
            .refresh_304(
                &request(b"GET", b"/multi", &[], 103),
                &stale2.entry,
                &head(
                    304,
                    &[
                        (b"etag", b"\"v1\""),
                        (b"vary", b"Accept-Encoding"),
                        (b"vary", b"*"),
                    ],
                    103,
                ),
            )
            .is_none()
    );
}

#[test]
fn head_200_with_private_or_set_cookie_evicts_cached_entry() {
    for (path, extra) in [
        (
            b"/priv".as_slice(),
            &[
                (
                    b"cache-control".as_slice(),
                    b"private, max-age=60".as_slice(),
                ),
                (b"etag", b"\"v1\""),
            ][..],
        ),
        (
            b"/cookie".as_slice(),
            &[
                (
                    b"cache-control".as_slice(),
                    b"public, max-age=60".as_slice(),
                ),
                (b"etag", b"\"v1\""),
                (b"set-cookie", b"sid=1"),
            ][..],
        ),
    ] {
        let cache = Cache::new(32_768, 8_192, 1);
        assert!(fill(
            &cache,
            &request(b"GET", path, &[], 100),
            &head(
                200,
                &[(b"cache-control", b"max-age=60"), (b"etag", b"\"v1\"")],
                100
            ),
            b"cached"
        ));
        cache.observe_head(&request(b"HEAD", path, &[], 101), &head(200, extra, 101));
        assert!(matches!(
            cache.lookup(&request(b"GET", path, &[], 102)),
            Lookup::Fill(_)
        ));
    }
}

#[test]
fn merged_for_304_handles_non_stored_private_and_rejects_mismatched_etag() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/p", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[
                (b"cache-control", b"max-age=1"),
                (b"etag", b"\"v1\""),
                (b"content-type", b"text/plain"),
            ],
            100
        ),
        b"payload"
    ));
    let Lookup::Stale(stale, _) = cache.lookup(&request(b"GET", b"/p", &[], 102)) else {
        panic!("expected stale")
    };
    let h304 = head(
        304,
        &[
            (b"etag", b"\"v1\""),
            (b"cache-control", b"private"),
            (b"set-cookie", b"a=b"),
        ],
        102,
    );
    // Not stored (removed), but merged_for_304 still produces a valid 200 for this client.
    assert!(
        cache
            .refresh_304(&request(b"GET", b"/p", &[], 102), &stale.entry, &h304)
            .is_none()
    );
    let merged = stale
        .entry
        .merged_for_304(&request(b"GET", b"/p", &[], 102), &h304)
        .expect("matching validator merges");
    assert_eq!(merged.status_code(), 200);
    assert_eq!(field(&merged.headers(), b"set-cookie"), b"a=b");
    assert_eq!(field(&merged.headers(), b"content-type"), b"text/plain");
    // Mismatched ETag must fail closed.
    let mismatch = head(304, &[(b"etag", b"\"v2\"")], 102);
    assert!(
        stale
            .entry
            .merged_for_304(&request(b"GET", b"/p", &[], 102), &mismatch)
            .is_none()
    );
}

#[test]
fn owned_fill_keeps_inflight_occupied_until_dropped() {
    let cache = std::sync::Arc::new(Cache::new(32_768, 8_192, 1));
    let req = request(b"GET", b"/swr", &[], 100);
    let Lookup::Fill(guard) = cache.lookup(&req) else {
        panic!("expected fill")
    };
    let owned = guard.into_owned(std::sync::Arc::clone(&cache));
    assert!(matches!(cache.lookup(&req), Lookup::Wait(_)));
    drop(owned);
    assert!(matches!(cache.lookup(&req), Lookup::Fill(_)));
}

#[test]
fn encoded_eligibility_respects_no_transform_content_encoding_and_head_only() {
    let cache = Cache::new(32_768, 8_192, 1);

    // Normal uncompressed GET entry is eligible.
    let ok_req = request(b"GET", b"/ok", &[], 100);
    assert!(fill(
        &cache,
        &ok_req,
        &head(
            200,
            &[
                (b"cache-control", b"max-age=60"),
                (b"content-type", b"text/plain"),
            ],
            100
        ),
        b"compressible body"
    ));
    let ok_entry = hit(&cache, &ok_req).entry;
    assert!(ok_entry.encoded_eligible());
    assert!(!ok_entry.no_transform());
    assert!(!ok_entry.has_content_encoding());

    // Quoted extension containing "no-transform" must not false-positive.
    let quoted_req = request(b"GET", b"/quoted", &[], 100);
    assert!(fill(
        &cache,
        &quoted_req,
        &head(
            200,
            &[(b"cache-control", b"max-age=60, ext=\"x, no-transform\"")],
            100
        ),
        b"body"
    ));
    assert!(hit(&cache, &quoted_req).entry.encoded_eligible());

    // Explicit `identity` Content-Encoding stays eligible.
    let id_req = request(b"GET", b"/identity", &[], 100);
    assert!(fill(
        &cache,
        &id_req,
        &head(
            200,
            &[
                (b"cache-control", b"max-age=60"),
                (b"content-encoding", b"identity"),
            ],
            100
        ),
        b"body"
    ));
    assert!(hit(&cache, &id_req).entry.encoded_eligible());

    // Single-line and multi-line no-transform, existing Content-Encoding, and
    // HEAD-only entries are all ineligible.
    for (target, method, headers, body) in [
        (
            b"/no-transform".as_slice(),
            b"GET".as_slice(),
            &[(
                b"cache-control".as_slice(),
                b"max-age=60, no-transform".as_slice(),
            )][..],
            b"body".as_slice(),
        ),
        (
            b"/no-transform-multi",
            b"GET",
            &[
                (b"cache-control", b"max-age=60"),
                (b"cache-control", b"No-Transform"),
            ],
            b"body",
        ),
        (
            b"/already-encoded",
            b"GET",
            &[
                (b"cache-control", b"max-age=60"),
                (b"content-encoding", b"br"),
            ],
            b"body",
        ),
        (
            b"/head-only",
            b"HEAD",
            &[(b"cache-control", b"max-age=60")],
            b"",
        ),
    ] {
        let r = request(method, target, &[], 100);
        assert!(fill(&cache, &r, &head(200, headers, 100), body));
        let entry = hit(&cache, &r).entry;
        assert!(
            !entry.encoded_eligible(),
            "{}",
            String::from_utf8_lossy(target)
        );
        assert!(!cache.store_encoded(&entry, Encoding::Gzip, b"gz".as_slice().into()));
        assert!(entry.encoded(Encoding::Gzip).is_none());
    }
    assert_eq!(cache.encoded_bytes(), 0);
}

#[test]
fn encoded_reuse_gating_is_tracked_per_coding() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/reuse", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(200, &[(b"cache-control", b"max-age=60")], 100),
        b"payload"
    ));
    let entry = hit(&cache, &r).entry;

    // Hit 1 skips (below threshold); Hit 2 claims once; concurrent/later hits skip.
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Gzip),
        Promote::Skip
    );
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Gzip),
        Promote::Claimed
    );
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Gzip),
        Promote::Skip
    );

    // Releasing an uncommitted claim (e.g. reload cancelled) lets the next hit claim again.
    entry.release_encoded_promotion(Encoding::Gzip);
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Gzip),
        Promote::Claimed
    );
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Gzip),
        Promote::Skip
    );

    // Another coding tracks its own state independently from 0.
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Zstd),
        Promote::Skip
    );
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Zstd),
        Promote::Claimed
    );
    assert_eq!(
        entry.try_claim_encoded_promotion(Encoding::Zstd),
        Promote::Skip
    );
}

#[test]
fn requests_only_if_cached_matches_control_parse() {
    assert!(requests_only_if_cached(&[(
        b"Cache-Control",
        b"only-if-cached"
    )]));
    assert!(requests_only_if_cached(&[(
        b"cache-control",
        b"max-age=60, only-if-cached"
    )]));
    assert!(!requests_only_if_cached(&[(
        b"Cache-Control",
        b"max-age=0"
    )]));
    assert!(!requests_only_if_cached(&[(
        b"Cache-Control",
        b"only-if-cached=1"
    )]));
    assert!(!requests_only_if_cached(&[(
        b"Cache-Control",
        b"only-if-cached, only-if-cached"
    )]));
    assert!(!requests_only_if_cached(&[]));
}

mod storage;
