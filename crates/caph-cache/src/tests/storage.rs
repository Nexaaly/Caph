//! Storage, invalidation and concurrency regression tests.

use super::*;
use std::{sync::Arc, time::Instant};

#[test]
fn unsafe_response_invalidation_is_same_origin_only() {
    let cache = Cache::new(32_768, 8_192, 1);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    for target in [b"/x".as_slice(), b"/same", b"/safe"] {
        assert!(fill(&cache, &request(b"GET", target, &[], 100), &h, b"x"));
    }
    cache.invalidate(
        &request(b"POST", b"/x", &[], 101),
        204,
        &[
            (b"location", b"https://example.test/same"),
            (b"content-location", b"https://other.test/safe"),
        ],
    );
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/x", &[], 102)),
        Lookup::Hit(_)
    ));
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/same", &[], 102)),
        Lookup::Hit(_)
    ));
    let _ = hit(&cache, &request(b"GET", b"/safe", &[], 102));
}

#[test]
fn hits_never_grow_the_clock_ring_and_churn_keeps_it_bounded() {
    let cache = Cache::new(1 << 24, 8_192, 1);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    for i in 0..1_000u32 {
        let target = format!("/item/{i}");
        assert!(fill(
            &cache,
            &request(b"GET", target.as_bytes(), &[], 100),
            &h,
            b"x"
        ));
    }
    let before = cache.ring_len();
    for _ in 0..5 {
        for i in 0..1_000u32 {
            let target = format!("/item/{i}");
            let _ = hit(&cache, &request(b"GET", target.as_bytes(), &[], 101));
        }
    }
    assert_eq!(cache.ring_len(), before, "a hit only sets a bit");
    // Replacing one key over and over (each time it went stale), with no
    // eviction pressure, leaves stale ring records behind; compaction must
    // keep them bounded.
    for round in 0..20_000u64 {
        let now = 1_000 + 2 * round;
        let req = request(b"GET", b"/churn", &[], now);
        let h = head(200, &[(b"cache-control", b"max-age=1")], now);
        let guard = match cache.lookup(&req) {
            Lookup::Fill(guard) | Lookup::Stale(_, Some(guard)) => guard,
            _ => panic!("expected a fill slot in round {round}"),
        };
        let mut writer = guard.begin(&req, &h).unwrap();
        assert!(writer.push(b"y"));
        assert!(writer.finish());
    }
    assert!(
        cache.ring_len() <= 2 * 1_001 + 64,
        "ring grew to {}",
        cache.ring_len()
    );
}

#[test]
fn a_poisoned_shard_keeps_serving() {
    // A panic while a shard lock is held must not turn every later request
    // for that route into another panic.
    let cache = Cache::new(32_768, 8_192, 2);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    assert!(fill(
        &cache,
        &request(b"GET", b"/before", &[], 100),
        &h,
        b"a"
    ));
    cache.poison_for_test();
    let served = hit(&cache, &request(b"GET", b"/before", &[], 101));
    assert_eq!(&*served.entry.body[0], b"a");
    assert!(fill(
        &cache,
        &request(b"GET", b"/after", &[], 101),
        &h,
        b"b"
    ));
    let _ = hit(&cache, &request(b"GET", b"/after", &[], 102));
    cache.invalidate(&request(b"POST", b"/after", &[], 103), 204, &[]);
    assert!(cache.accounted_bytes() > 0);
}

#[test]
fn a_changed_resource_replaces_its_stale_entry() {
    // Revalidation can return a new full response; without a fill slot for
    // it, the stale entry would stay forever and every request would miss.
    let cache = Cache::new(32_768, 8_192, 1);
    let v1 = head(
        200,
        &[(b"cache-control", b"max-age=10"), (b"etag", b"\"v1\"")],
        100,
    );
    assert!(fill(
        &cache,
        &request(b"GET", b"/doc", &[], 100),
        &v1,
        b"version one"
    ));
    let later = request(b"GET", b"/doc", &[], 120);
    let Lookup::Stale(stale, Some(guard)) = cache.lookup(&later) else {
        panic!("a stale entry hands out its fill slot");
    };
    assert_eq!(
        stale.conditional.if_none_match.as_deref(),
        Some(&b"\"v1\""[..])
    );
    // A concurrent request finds the slot taken and forwards on its own.
    assert!(matches!(cache.lookup(&later), Lookup::Stale(_, None)));
    let v2 = head(
        200,
        &[(b"cache-control", b"max-age=10"), (b"etag", b"\"v2\"")],
        120,
    );
    let mut writer = guard.begin(&later, &v2).unwrap();
    assert!(writer.push(b"version two"));
    assert!(writer.finish());
    let served = hit(&cache, &request(b"GET", b"/doc", &[], 121));
    assert_eq!(&*served.entry.body[0], b"version two");
}

#[test]
fn lru_budget_and_entry_limit_abort() {
    let cache = Cache::new(700, 400, 1);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    assert!(fill(
        &cache,
        &request(b"GET", b"/a", &[], 100),
        &h,
        &[b'a'; 100]
    ));
    assert!(fill(
        &cache,
        &request(b"GET", b"/b", &[], 100),
        &h,
        &[b'b'; 100]
    ));
    let _ = hit(&cache, &request(b"GET", b"/a", &[], 100));
    assert!(fill(
        &cache,
        &request(b"GET", b"/c", &[], 100),
        &h,
        &[b'c'; 100]
    ));
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/b", &[], 101)),
        Lookup::Hit(_)
    ));
    assert!(cache.accounted_bytes() <= 700);
    let big = Cache::new(2_000, 250, 1);
    let r = request(b"GET", b"/large", &[], 100);
    let Lookup::Fill(f) = big.lookup(&r) else {
        panic!()
    };
    let mut w = f.begin(&r, &h).unwrap();
    assert!(!w.push(&[b'x'; 300]));
    assert!(!w.finish());
    assert_eq!(big.accounted_bytes(), 0);
}

#[test]
fn hop_by_hop_fields_are_never_stored() {
    let cache = Cache::new(32_768, 8_192, 1);
    let h = head(
        200,
        &[
            (b"cache-control", b"max-age=60"),
            (b"connection", b"X-Hop"),
            (b"x-hop", b"secret"),
            (b"transfer-encoding", b"chunked"),
        ],
        100,
    );
    assert!(fill(&cache, &request(b"GET", b"/x", &[], 100), &h, b"x"));
    let headers = hit(&cache, &request(b"GET", b"/x", &[], 101)).headers();
    assert!(
        !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"x-hop")
            || n.eq_ignore_ascii_case(b"connection")
            || n.eq_ignore_ascii_case(b"transfer-encoding"))
    );
}

#[test]
fn incomplete_content_length_cannot_commit() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    let h = head(
        200,
        &[
            (b"cache-control", b"max-age=60"),
            (b"content-length", b"10"),
        ],
        100,
    );
    let Lookup::Fill(f) = cache.lookup(&r) else {
        panic!()
    };
    let mut w = f.begin(&r, &h).unwrap();
    assert!(w.push(b"short"));
    assert!(!w.finish());
    assert_eq!(cache.accounted_bytes(), 0);
}

#[test]
fn collapsed_concurrent_misses_share_one_fill() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cache = Arc::new(Cache::new(32_768, 8_192, 1));
        let r = request(b"GET", b"/x", &[], 100);
        let Lookup::Fill(filler) = cache.lookup(&r) else {
            panic!()
        };
        let barrier = Arc::new(tokio::sync::Barrier::new(9));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                let req = request(b"GET", b"/x", &[], 100);
                let Lookup::Wait(wait) = cache.lookup(&req) else {
                    panic!("wait")
                };
                barrier.wait().await;
                let Some(Lookup::Hit(served)) =
                    cache.resume(wait, &req, Duration::from_secs(1)).await
                else {
                    panic!("collapsed hit")
                };
                assert_eq!(served.status, Status::Collapsed);
                assert_eq!(&*served.entry.body[0], b"body");
            }));
        }
        barrier.wait().await;
        let mut writer = filler
            .begin(&r, &head(200, &[(b"cache-control", b"max-age=60")], 100))
            .unwrap();
        assert!(writer.push(b"body"));
        assert!(writer.finish());
        for task in tasks {
            task.await.unwrap();
        }
    });
}

#[test]
fn dropped_or_nonstorable_filler_releases_waiters() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for storable in [false, true] {
            let cache = Cache::new(32_768, 8_192, 1);
            let r = request(b"GET", b"/x", &[], 100);
            let Lookup::Fill(filler) = cache.lookup(&r) else {
                panic!()
            };
            let Lookup::Wait(mut waiter) = cache.lookup(&r) else {
                panic!()
            };
            if storable {
                drop(filler);
            } else {
                assert!(
                    filler
                        .begin(&r, &head(200, &[(b"cache-control", b"no-store")], 100))
                        .is_none()
                );
            }
            assert!(!waiter.wait(Duration::from_millis(20)).await);
        }
    });
}

#[test]
fn invalidation_cancels_inflight_fill_without_canceling_new_one() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    let Lookup::Fill(old) = cache.lookup(&r) else {
        panic!()
    };
    let mut old_writer = old.begin(&r, &h).unwrap();
    assert!(old_writer.push(b"old"));
    cache.invalidate(&request(b"POST", b"/x", &[], 101), 204, &[]);
    let Lookup::Fill(new) = cache.lookup(&r) else {
        panic!("new fill")
    };
    assert!(!old_writer.finish());
    let mut new_writer = new.begin(&r, &h).unwrap();
    assert!(new_writer.push(b"new"));
    assert!(new_writer.finish());
    assert_eq!(&*hit(&cache, &r).entry.body[0], b"new");
}

#[test]
fn head_response_refreshes_matching_get_and_invalidates_mismatch() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[
                (b"cache-control", b"max-age=1"),
                (b"etag", b"\"v1\""),
                (b"content-length", b"4")
            ],
            100
        ),
        b"body"
    ));
    cache.observe_head(
        &request(b"HEAD", b"/x", &[], 102),
        &head(
            200,
            &[
                (b"cache-control", b"max-age=60"),
                (b"etag", b"\"v1\""),
                (b"content-length", b"4"),
            ],
            102,
        ),
    );
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/x", &[], 103)),
        Lookup::Hit(_)
    ));
    cache.observe_head(
        &request(b"HEAD", b"/x", &[], 104),
        &head(
            200,
            &[
                (b"cache-control", b"max-age=60"),
                (b"etag", b"\"v2\""),
                (b"content-length", b"4"),
            ],
            104,
        ),
    );
    assert!(!matches!(
        cache.lookup(&request(b"GET", b"/x", &[], 105)),
        Lookup::Hit(_)
    ));
}

#[test]
fn only_matching_304_can_refresh_and_only_server_errors_use_stale() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(
            200,
            &[
                (b"cache-control", b"max-age=1, stale-if-error=20"),
                (b"etag", b"\"v1\"")
            ],
            100
        ),
        b"body"
    ));
    let later = request(b"GET", b"/x", &[], 103);
    let Lookup::Stale(stale, _) = cache.lookup(&later) else {
        panic!()
    };
    assert!(
        cache
            .refresh_304(
                &later,
                &stale.entry,
                &head(304, &[(b"etag", b"\"v2\"")], 103)
            )
            .is_none()
    );
    assert!(stale.on_error(&later, Some(503)).is_some());
    assert!(stale.on_error(&later, None).is_some());
    assert!(stale.on_error(&later, Some(404)).is_none());
    let request_extension = request(
        b"GET",
        b"/x",
        &[(b"cache-control", b"stale-if-error=1")],
        105,
    );
    let Lookup::Stale(s, _) = cache.lookup(&request_extension) else {
        panic!()
    };
    assert!(!s.may_serve_on_error);
}

#[test]
fn validation_304_no_store_removes_old_entry() {
    let cache = Cache::new(32_768, 8_192, 1);
    let r = request(b"GET", b"/x", &[], 100);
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
    let Lookup::Stale(s, _) = cache.lookup(&request(b"GET", b"/x", &[], 102)) else {
        panic!()
    };
    assert!(
        cache
            .refresh_304(
                &r,
                &s.entry,
                &head(
                    304,
                    &[(b"cache-control", b"no-store"), (b"etag", b"\"v1\"")],
                    102
                )
            )
            .is_none()
    );
    assert_eq!(cache.accounted_bytes(), 0);
}

#[test]
fn relative_location_is_canonicalized_for_invalidation() {
    let cache = Cache::new(32_768, 8_192, 1);
    let target = b"/dir/other";
    assert!(fill(
        &cache,
        &request(b"GET", target, &[], 100),
        &head(200, &[(b"cache-control", b"max-age=60")], 100),
        b"x"
    ));
    cache.invalidate(
        &request(b"PATCH", b"/dir/item", &[], 101),
        200,
        &[(b"location", b"other")],
    );
    assert!(!matches!(
        cache.lookup(&request(b"GET", target, &[], 102)),
        Lookup::Hit(_)
    ));
}

#[test]
fn lookup_microbenchmark_smoke() {
    let cache = Cache::new(32_768, 8_192, 4);
    let r = request(b"GET", b"/hot", &[], 100);
    assert!(fill(
        &cache,
        &r,
        &head(200, &[(b"cache-control", b"max-age=60")], 100),
        b"x"
    ));
    let start = Instant::now();
    for _ in 0..10_000 {
        assert!(matches!(cache.lookup(&r), Lookup::Hit(_)));
    }
    eprintln!("10k single-thread cache lookups: {:?}", start.elapsed());
}

#[test]
fn stats_count_entries_bytes_hits_and_misses() {
    let cache = Cache::new(32_768, 8_192, 2);
    let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
    assert!(fill(&cache, &request(b"GET", b"/a", &[], 100), &h, b"aaaa"));
    assert!(fill(&cache, &request(b"GET", b"/b", &[], 100), &h, b"bb"));
    hit(&cache, &request(b"GET", b"/a", &[], 101));
    hit(&cache, &request(b"GET", b"/a", &[], 102));
    let stats = cache.stats();
    assert_eq!((stats.entries, stats.hits, stats.misses), (2, 2, 2));
    assert_eq!(stats.bytes, cache.accounted_bytes());
    // Stale: a revalidation asks the origin, so it counts as a miss.
    assert!(matches!(
        cache.lookup(&request(b"GET", b"/a", &[], 200)),
        Lookup::Stale(..)
    ));
    assert_eq!(cache.stats().misses, 3);
}

#[test]
fn a_refreshed_fill_wakes_waiters_to_look_again() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cache = Cache::new(32_768, 8_192, 1);
        let r = request(b"GET", b"/x", &[], 100);
        let Lookup::Fill(filler) = cache.lookup(&r) else {
            panic!()
        };
        let Lookup::Wait(mut waiter) = cache.lookup(&r) else {
            panic!()
        };
        filler.refreshed();
        assert!(waiter.wait(Duration::from_millis(20)).await);
    });
}

#[test]
fn writer_abort_immediately_frees_chunks_and_wakes_collapsed_waiters() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cache = Cache::new(4096, 512, 1);
        let r = request(b"GET", b"/stream", &[], 100);
        let h = head(200, &[(b"cache-control", b"max-age=60")], 100);
        let Lookup::Fill(filler) = cache.lookup(&r) else {
            panic!("expected fill")
        };
        let Lookup::Wait(mut waiter) = cache.lookup(&r) else {
            panic!("expected wait")
        };
        let mut writer = filler.begin(&r, &h).unwrap();
        assert!(writer.push(&[b'a'; 128]));
        assert_eq!(writer.buffered_chunks(), 1);

        // Poll the collapsed waiter to `Pending` BEFORE aborting so we prove
        // live wakeup rather than an already-completed watch state.
        let wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut wait_fut = Box::pin(waiter.wait(Duration::from_secs(5)));
        assert_eq!(
            wait_fut.as_mut().poll(&mut cx),
            Poll::Pending,
            "collapsed waiter must park while fill is active"
        );

        // Exceeding max_entry must abort immediately while `writer` is still alive.
        assert!(!writer.push(&[b'b'; 512]));
        assert_eq!(writer.buffered_chunks(), 0, "chunks released on abort");
        assert_eq!(writer.buffered_bytes(), 0);
        // Smaller post-abort chunks must not allocate or re-buffer.
        assert!(!writer.push(b"tiny"));
        assert_eq!(writer.buffered_chunks(), 0);

        // Waiter waker fired and future resolves immediately without dropping `writer`.
        assert!(
            wakes.0.load(Ordering::SeqCst) > 0,
            "aborting writer must wake parked collapsed waiter immediately"
        );
        assert_eq!(
            wait_fut.as_mut().poll(&mut cx),
            Poll::Ready(false),
            "parked waiter resolves to false while writer is still alive"
        );
        assert!(!writer.finish());
    });
}
