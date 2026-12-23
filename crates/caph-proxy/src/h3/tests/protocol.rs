//! Protocol, timer, backpressure, GSO fallback, `EMSGSIZE`, and cross-worker
//! CID migration unit tests for the single-task HTTP/3 QUIC reactor.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use caph_http::{
    h3::{
        self, code,
        frame::{FrameReader, Item, kind},
        server as h3s,
    },
    io::{read_buf, write_all},
    qpack,
};
use caph_obs::tasks::Heartbeat;
use caph_quic::{
    cid::{CidMint, LOCAL_CID_LEN},
    conn::{GsoTransmit, MIN_DATAGRAM_SIZE, State},
    packet::{self, ConnectionId, VERSION_1},
    retry,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Notify, watch},
};

use super::{
    Harness, MockBatchSocket, TestClient, counting_waker, decode_h3_response_body,
    h3_control_settings, h3_data, h3_headers, run_rt, test_server_with_global,
};
use crate::{
    h3::{
        HandshakeGuard, PortGroup, RetryPolicy, auto_handshake_threshold,
        conn::{INBOUND_LIMIT, Request, SEND_BUFFER},
        reactor::Reactor,
        serve_endpoint, should_retry,
        tx::TxQueue,
    },
    mux::{Command, PackedFields, PayloadChunk, Shared},
    runtime::Shared as Server,
};

#[test]
fn endpoint_answers_version_negotiation_and_exits_promptly_on_stop() {
    run_rt(async {
        let config = caph_config::load_str(
            "Caphfile",
            "{\n  https_port 8443\n}\nhttp://h3.test {\n  respond / \"ok\"\n}\n",
            &|_| None,
        )
        .unwrap();
        let server = Server::new(config).unwrap();
        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let ep = tokio::spawn(serve_endpoint(
            server,
            server_sock,
            8443,
            stop_rx,
            None,
            Heartbeat::detached(),
        ));

        let mut probe = vec![0u8; 1200];
        probe[0] = 0xc0;
        probe[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
        probe[5] = 8;
        probe[6..14].copy_from_slice(&[0x11; 8]);
        probe[14] = 8;
        probe[15..23].copy_from_slice(&[0x22; 8]);
        client_sock.send_to(&probe, server_addr).await.unwrap();
        let mut reply = [0u8; 256];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), client_sock.recv_from(&mut reply))
                .await
                .expect("Version Negotiation received")
                .unwrap();
        assert!(n >= 7);
        assert_eq!(
            &reply[1..5],
            &[0, 0, 0, 0],
            "Version Negotiation has version 0"
        );

        let stopped_at = Instant::now();
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_millis(200), ep)
            .await
            .expect("endpoint exited promptly on stop")
            .unwrap();
        assert!(stopped_at.elapsed() < Duration::from_millis(100));
    });
}

#[test]
fn retry_policy_thresholds_and_handshake_guard_behave_cleanly() {
    assert_eq!(auto_handshake_threshold(4), 2);
    assert_eq!(auto_handshake_threshold(8), 4);
    assert_eq!(auto_handshake_threshold(10), 5);
    assert_eq!(auto_handshake_threshold(16), 8);
    assert_eq!(auto_handshake_threshold(32), 16);
    assert_eq!(auto_handshake_threshold(256), 16);
    assert_eq!(auto_handshake_threshold(384), 24);
    assert_eq!(auto_handshake_threshold(1024), 64);
    assert_eq!(auto_handshake_threshold(524_160), 1024);

    assert!(!should_retry(RetryPolicy::Auto, 0, 0, 1024, 0));
    assert!(!should_retry(RetryPolicy::Auto, 63, 63, 1024, 63));
    assert!(should_retry(RetryPolicy::Auto, 64, 64, 1024, 64));
    assert!(!should_retry(RetryPolicy::Auto, 0, 767, 1024, 0));
    assert!(should_retry(RetryPolicy::Auto, 0, 768, 1024, 0));
    assert!(should_retry(RetryPolicy::Always, 0, 0, 1024, 0));
    assert!(!should_retry(RetryPolicy::Never, 1000, 1024, 1024, 1000));
    assert!(!should_retry(RetryPolicy::AutoThreshold(3), 2, 2, 1024, 2));
    assert!(should_retry(RetryPolicy::AutoThreshold(3), 3, 3, 1024, 3));

    let counter = Arc::new(AtomicUsize::new(0));
    let mut g1 = HandshakeGuard::acquire(&counter);
    let g2 = HandshakeGuard::acquire(&counter);
    let g3 = HandshakeGuard::validated();
    assert_eq!(counter.load(Ordering::Relaxed), 2);
    g1.release();
    g1.release();
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(g1);
    drop(g3);
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(g2);
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

#[test]
fn gso_eio_splits_3_segment_buffer_losslessly_and_latches_gso_off() {
    const EIO: i32 = 5;
    let gso_flag = Arc::new(AtomicBool::new(true));
    let mut tx = TxQueue::with_gso_override(Some(Arc::clone(&gso_flag)));
    let sock = MockBatchSocket::new(false);
    sock.state.lock().unwrap().fail_gso_errno = Some(EIO);
    // Also exercise partial sends mid-split (2 chunks then 1 chunk).
    sock.state.lock().unwrap().max_send_per_call = Some(2);

    let to: SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let seg1 = vec![0x11u8; 1200];
    let seg2 = vec![0x22u8; 1200];
    let seg3 = vec![0x33u8; 517];
    let (idx, buf) = tx.alloc_buf().unwrap();
    buf[0..1200].copy_from_slice(&seg1);
    buf[1200..2400].copy_from_slice(&seg2);
    buf[2400..2917].copy_from_slice(&seg3);
    tx.push_gso(
        7,
        idx,
        GsoTransmit {
            to,
            len: 2917,
            segment_size: 1200,
            segments: 3,
        },
    );

    let (_, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut emsgsize_calls = Vec::new();
    let outcome = tx.flush(&mut cx, &sock, &mut |h| emsgsize_calls.push(h));
    assert!(outcome.sent_any);
    assert!(!outcome.blocked);
    assert!(tx.is_empty());
    assert!(emsgsize_calls.is_empty());
    assert!(
        !gso_flag.load(Ordering::Relaxed),
        "EIO on GSO must latch GSO_ENABLED = false"
    );
    assert_eq!(tx.max_gso_segments(), 1);

    let delivered = sock.take_sent();
    assert_eq!(delivered.len(), 3, "all 3 segments delivered losslessly");
    assert_eq!(delivered[0], (to, seg1));
    assert_eq!(delivered[1], (to, seg2));
    assert_eq!(delivered[2], (to, seg3));
    let records = sock.take_tx_records();
    assert_eq!(records.len(), 3);
    assert!(
        records.iter().all(|r| r.segment_size == 0 && r.to == to),
        "fallback must send plain datagrams (segment_size == 0): {records:?}"
    );
    let raw_lens: Vec<usize> = records.iter().map(|r| r.raw_len).collect();
    assert_eq!(raw_lens, vec![1200, 1200, 517]);
}

#[test]
fn gso_einval_and_eperm_split_single_burst_without_disabling_gso_and_emsgsize_clamps_conn() {
    const EINVAL: i32 = 22;
    const EPERM: i32 = 1;
    const EMSGSIZE: i32 = 90;
    const ENOPROTOOPT: i32 = 92;
    let to: SocketAddr = "127.0.0.1:44445".parse().unwrap();
    let (_, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    // 1. EINVAL and EPERM split ONLY the failing burst while keeping GSO enabled globally.
    for errno in [EINVAL, EPERM] {
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut tx = TxQueue::with_gso_override(Some(Arc::clone(&gso_flag)));
        let sock = MockBatchSocket::new(false);
        sock.state.lock().unwrap().fail_gso_errno = Some(errno);

        let seg1 = vec![0xaa; 1452];
        let seg2 = vec![0xbb; 600];
        let (idx, buf) = tx.alloc_buf().unwrap();
        buf[..1452].copy_from_slice(&seg1);
        buf[1452..2052].copy_from_slice(&seg2);
        tx.push_gso(
            9,
            idx,
            GsoTransmit {
                to,
                len: 2052,
                segment_size: 1452,
                segments: 2,
            },
        );
        let mut clamped = Vec::new();
        let outcome = tx.flush(&mut cx, &sock, &mut |h| clamped.push(h));
        assert!(outcome.sent_any);
        assert!(!outcome.blocked);
        assert!(tx.is_empty());
        assert!(clamped.is_empty());
        assert!(
            gso_flag.load(Ordering::Relaxed),
            "errno {errno} must NOT disable GSO globally"
        );
        assert!(tx.max_gso_segments() > 1);
        assert_eq!(sock.take_sent(), vec![(to, seg1), (to, seg2)]);
    }

    // 2. Linux 6.1 path: GSO send genuinely hits EINVAL first, splits into
    //    plain datagrams, plain send hits EMSGSIZE -> clamps ONLY that conn
    //    while keeping GSO enabled globally.
    {
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut tx = TxQueue::with_gso_override(Some(Arc::clone(&gso_flag)));
        let sock = MockBatchSocket::new(false);
        {
            let mut st = sock.state.lock().unwrap();
            st.fail_gso_errno = Some(EINVAL);
            st.fail_plain_errno = Some(EMSGSIZE);
        }
        let (idx, buf) = tx.alloc_buf().unwrap();
        buf[..2904].fill(0xcc);
        tx.push_gso(
            42,
            idx,
            GsoTransmit {
                to,
                len: 2904,
                segment_size: 1452,
                segments: 2,
            },
        );
        let mut clamped = Vec::new();
        let outcome = tx.flush(&mut cx, &sock, &mut |h| clamped.push(h));
        assert!(outcome.sent_any);
        assert!(tx.is_empty());
        assert_eq!(
            sock.state.lock().unwrap().gso_errors,
            vec![EINVAL],
            "GSO attempt must have failed with EINVAL before falling back to plain split"
        );
        assert_eq!(
            clamped,
            vec![42],
            "EMSGSIZE on plain split chunk after EINVAL must clamp owning conn"
        );
        assert!(
            gso_flag.load(Ordering::Relaxed),
            "per-flow EINVAL + EMSGSIZE must keep GSO enabled globally"
        );
    }

    // 3. ENOPROTOOPT permanently latches GSO off globally.
    {
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut tx = TxQueue::with_gso_override(Some(Arc::clone(&gso_flag)));
        let sock = MockBatchSocket::new(false);
        sock.state.lock().unwrap().fail_gso_errno = Some(ENOPROTOOPT);
        let (idx, buf) = tx.alloc_buf().unwrap();
        buf[..1200].fill(0xdd);
        tx.push_gso(
            1,
            idx,
            GsoTransmit {
                to,
                len: 1200,
                segment_size: 1200,
                segments: 1,
            },
        );
        let _ = tx.flush(&mut cx, &sock, &mut |_| {});
        assert!(!gso_flag.load(Ordering::Relaxed));
        assert_eq!(tx.max_gso_segments(), 1);
    }
}

#[test]
fn active_conn_guard_try_acquire_enforces_exact_cap() {
    use super::super::ActiveConnGuard;
    let counter = Arc::new(AtomicUsize::new(0));
    let g1 = ActiveConnGuard::try_acquire(&counter, 2).expect("slot 1");
    let g2 = ActiveConnGuard::try_acquire(&counter, 2).expect("slot 2");
    assert!(
        ActiveConnGuard::try_acquire(&counter, 2).is_none(),
        "must fail atomically at exact cap"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    drop(g1);
    let g3 = ActiveConnGuard::try_acquire(&counter, 2).expect("reclaimed slot");
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    drop(g2);
    drop(g3);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[test]
fn unvalidated_migration_with_32_ack_ranges_and_190b_ping_does_not_spin_worker() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;

        // Build 32 disjoint ACK ranges by skipping every second packet number.
        for _ in 0..32 {
            h.client.next_pn[2] += 1;
            h.client.send_ping();
            h.send_client_datagrams();
        }
        h.pump().await;
        let _ = h.socket.take_sent();

        // Migrate to a new source port with one ~190 B in-order PING and ignore
        // the server's PATH_CHALLENGE.
        let new_remote: SocketAddr = "127.0.0.1:59876".parse().unwrap();
        let pn = h.client.next_pn[2];
        h.client.next_pn[2] += 1;
        let mut ping = Vec::new();
        let phase = h.client.one_rtt.as_ref().unwrap().phase();
        let pn_at = packet::write_short_header(&mut ping, &h.client.dcid, false, phase, pn, 2);
        let header_end = ping.len();
        caph_quic::frame::write_ping(&mut ping);
        ping.resize(header_end + 160, 0);
        h.client
            .one_rtt
            .as_mut()
            .unwrap()
            .seal(&mut ping, 0, pn_at, header_end, pn);
        assert!((180..=210).contains(&ping.len()), "len={}", ping.len());
        h.socket.push_rx(new_remote, ping);

        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);

        // Wait past the 25 ms delayed-ACK timer so the timer fires, then poll
        // and verify zero busy-spin wakes over the next 30 ms!
        tokio::time::sleep(Duration::from_millis(35)).await;
        wakes.0.store(0, Ordering::SeqCst);
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
        let immediate_wakes = wakes.0.load(Ordering::SeqCst);
        assert_eq!(
            immediate_wakes, 0,
            "reactor must not self-wake in a 100% CPU spin loop after overdue ACK timer"
        );
        // Shortened ACK must have been sent cleanly within the 3x amplification budget.
        let sent = h.socket.take_sent();
        assert!(!sent.is_empty(), "shortened ACK/PATH_CHALLENGE transmitted");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            wakes.0.load(Ordering::SeqCst) <= 4,
            "no spin wakes after ACK cleared: {}",
            wakes.0.load(Ordering::SeqCst)
        );
    });
}

#[test]
fn overdue_timer_after_zero_packet_drive_backs_off_without_spinning() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        let _ = h.socket.take_sent();

        // Install an overdue deadline (`<= now`) that `on_timeout` and `drive`
        // cannot clear while producing ZERO outbound packets (`!produced_tx`),
        // with the socket unblocked (`!tx_blocked`) and TX queue non-full
        // (`tx_queue.has_room()`). Without the `!produced_tx` guard in
        // `Reactor::drive_dirty`, `poll` would spin 8 ticks and immediately
        // self-wake (`immediate_wakes > 0`) at 100% CPU.
        let past = Instant::now() - Duration::from_millis(10);
        h.conn_mut().shutdown_deadline = Some(past);
        h.reactor.mark_dirty(0);

        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        let before_poll = Instant::now();
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);

        assert!(!h.reactor.tx_blocked, "socket is NOT blocked");
        assert!(h.reactor.tx_queue.has_room(), "TX queue is NOT full");
        assert!(
            h.socket.take_sent().is_empty(),
            "drive must have produced 0 packets"
        );
        assert!(
            h.conn().next_deadline().is_some_and(|d| d <= before_poll),
            "overdue deadline must still be due"
        );
        assert!(
            h.conn()
                .scheduled_deadline
                .is_some_and(|d| d >= before_poll + Duration::from_millis(4)),
            "scheduled_deadline must be backed off forward by BLOCKED_TIMER_RETRY"
        );
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            0,
            "reactor must NOT self-wake immediately on an unsendable overdue timer"
        );

        // Verify the short ~5 ms fallback timer still wakes once cleanly.
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            wakes.0.load(Ordering::SeqCst) >= 1,
            "fallback timer waker must still fire after ~5 ms"
        );
    });
}

#[test]
fn emsgsize_clamps_connection_pmtu_without_disabling_gso() {
    const EMSGSIZE: i32 = 90;
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;

        let gso_flag = Arc::clone(&h.gso_flag);
        assert!(gso_flag.load(Ordering::Relaxed));
        h.socket.state.lock().unwrap().next_send_err = Some(EMSGSIZE);

        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        h.client.send_stream(0, &req, true);
        h.pump().await;

        assert!(
            gso_flag.load(Ordering::Relaxed),
            "EMSGSIZE must NOT disable GSO globally"
        );
        assert_eq!(
            h.conn().quic.max_datagram_size(),
            MIN_DATAGRAM_SIZE,
            "EMSGSIZE must clamp connection PMTU back to 1200"
        );
    });
}

#[test]
fn cross_worker_cid_routing_forwards_1_hop_without_stateless_reset() {
    run_rt(async {
        let (_dir, server, client_tls) = test_server_with_global("", "");
        let (port_shared, mut rxs) = PortGroup::create(2);
        let rx1 = Arc::new(Mutex::new(Some(rxs.pop().unwrap())));
        let rx0 = Arc::new(Mutex::new(Some(rxs.pop().unwrap())));
        let (_stop_tx, stop_rx) = watch::channel(false);

        let sock0 = MockBatchSocket::new(false);
        let sock1 = MockBatchSocket::new(false);
        let mut w0 = Box::new(Reactor::new(
            Arc::clone(&server),
            sock0.clone(),
            8443,
            0,
            Arc::clone(&port_shared),
            Some(rx0),
            stop_rx.clone(),
            None,
            Heartbeat::detached(),
            RetryPolicy::Never,
            Some(Arc::new(AtomicBool::new(true))),
        ));
        let mut w1 = Box::new(Reactor::new(
            Arc::clone(&server),
            sock1.clone(),
            8443,
            1,
            Arc::clone(&port_shared),
            Some(rx1),
            stop_rx,
            None,
            Heartbeat::detached(),
            RetryPolicy::Never,
            Some(Arc::new(AtomicBool::new(true))),
        ));

        let mut client = Box::new(TestClient::with_window(client_tls, 4 << 20, 4 << 20));
        let remote_a: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let remote_b: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let (_, waker) = counting_waker();

        // 1. Complete QUIC handshake + H3 SETTINGS on worker 0.
        for _ in 0..80 {
            while let Some(d) = client.datagram() {
                sock0.push_rx(remote_a, d);
            }
            let mut cx = Context::from_waker(&waker);
            let _ = w0.poll(&mut cx);
            for (_, d) in sock0.take_sent() {
                client.receive(d);
            }
            if !client.tls.is_handshaking() && !client.issued_server_cids.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!client.tls.is_handshaking(), "handshake completed on w0");
        assert_eq!(
            CidMint::decode_worker(client.dcid.as_slice(), port_shared.cid_key),
            Some(0),
            "initial local CID must carry worker 0 tag"
        );
        // Every NEW_CONNECTION_ID rotated by Connection::issue_cid must also carry worker 0 tag!
        assert!(
            !client.issued_server_cids.is_empty(),
            "server issued extra NEW_CONNECTION_ID"
        );
        for cid in &client.issued_server_cids {
            assert_eq!(
                CidMint::decode_worker(cid.as_slice(), port_shared.cid_key),
                Some(0),
                "rotated NEW_CONNECTION_ID must also decode to worker 0"
            );
        }

        client.send_stream(2, &h3_control_settings(), false);
        for _ in 0..40 {
            while let Some(d) = client.datagram() {
                sock0.push_rx(remote_a, d);
            }
            let mut cx = Context::from_waker(&waker);
            let _ = w0.poll(&mut cx);
            for (_, d) in sock0.take_sent() {
                client.receive(d);
            }
            if client.streams.contains_key(&3) {
                break;
            }
            tokio::task::yield_now().await;
        }

        // 2. Client NAT-rebinds to `remote_b` AND switches to a rotated server CID,
        //    so its 1-RTT HTTP/3 request lands on the WRONG worker (`w1`)!
        client.dcid = client.issued_server_cids[0];
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        client.send_stream(0, &req, true);

        for _ in 0..60 {
            while let Some(d) = client.datagram() {
                // Deliver EVERY client packet to wrong worker `w1`!
                sock1.push_rx(remote_b, d);
            }
            let mut cx = Context::from_waker(&waker);
            let _ = w1.poll(&mut cx);
            // `w1` MUST NOT emit a stateless reset for w0's CID!
            assert!(
                sock1.take_sent().is_empty(),
                "non-owning worker w1 must forward, never emit stateless reset"
            );
            let _ = w0.poll(&mut cx);
            for (_, d) in sock0.take_sent() {
                client.receive(d);
            }
            if client.streams.get(&0).is_some_and(|(_, fin)| *fin) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(client.stateless_resets_received, 0);
        let (wire, fin) = client.streams.get(&0).expect("response on stream 0");
        assert!(*fin);
        assert_eq!(decode_h3_response_body(wire), b"hello");

        // 3. Loop-freedom check: an unknown short header stamped for w0 arriving
        //    at w1 forwards ONCE to w0, and w0 emits a stateless reset (no ping-pong).
        let ghost_cid = CidMint::new(0, port_shared.cid_key).generate();
        let mut unknown_short = Vec::new();
        packet::write_short_header(&mut unknown_short, &ghost_cid, false, false, 1, 2);
        unknown_short.resize(40, 0xaa);
        sock1.push_rx(remote_b, unknown_short);
        let mut cx = Context::from_waker(&waker);
        let _ = w1.poll(&mut cx);
        assert!(sock1.take_sent().is_empty(), "w1 forwarded ghost CID to w0");
        let _ = w0.poll(&mut cx);
        let resets = sock0.take_sent();
        assert_eq!(resets.len(), 1, "owning worker w0 emitted stateless reset");
        assert_eq!(resets[0].1.len(), 39);
        assert_eq!(
            &resets[0].1[resets[0].1.len() - 16..],
            &caph_quic::cid::reset_token(&port_shared.reset_key, &ghost_cid)
        );

        // 4. Retried Initial forwarding: w0 issues Retry (with w0-tagged retry_scid),
        //    retried Initial lands on w1, w1 forwards 1 hop to w0, w0 validates!
        w0.retry_policy = RetryPolicy::Always;
        let odcid = ConnectionId::new(&[0x42; 8]).unwrap();
        let cscid = ConnectionId::new(&[0x24; 8]).unwrap();
        let mut first_init = Vec::with_capacity(1200);
        first_init.push(0xc1);
        first_init.extend_from_slice(&VERSION_1.to_be_bytes());
        first_init.push(odcid.len() as u8);
        first_init.extend_from_slice(odcid.as_slice());
        first_init.push(cscid.len() as u8);
        first_init.extend_from_slice(cscid.as_slice());
        first_init.push(0); // empty token
        let len_at = first_init.len();
        first_init.extend_from_slice(&[0, 0, 0, 0]);
        first_init.resize(1200, 0);
        packet::patch_length(&mut first_init, len_at, 1200 - (len_at + 2));

        let retry_remote: SocketAddr = "127.0.0.1:50099".parse().unwrap();
        sock0.push_rx(retry_remote, first_init);
        let _ = w0.poll(&mut cx);
        let retry_replies = sock0.take_sent();
        assert_eq!(retry_replies.len(), 1, "w0 sent stateless Retry");
        let parsed_retry =
            retry::parse_retry_packet(&retry_replies[0].1, &odcid).expect("valid Retry packet");
        assert_eq!(parsed_retry.scid.len(), LOCAL_CID_LEN);
        assert_eq!(
            CidMint::decode_worker(parsed_retry.scid.as_slice(), port_shared.cid_key),
            Some(0)
        );

        let mut retried_init = Vec::with_capacity(1200);
        retried_init.push(0xc1);
        retried_init.extend_from_slice(&VERSION_1.to_be_bytes());
        retried_init.push(parsed_retry.scid.len() as u8);
        retried_init.extend_from_slice(parsed_retry.scid.as_slice());
        retried_init.push(cscid.len() as u8);
        retried_init.extend_from_slice(cscid.as_slice());
        caph_quic::varint::write(&mut retried_init, parsed_retry.token.len() as u64);
        retried_init.extend_from_slice(parsed_retry.token);
        let len_at = retried_init.len();
        retried_init.extend_from_slice(&[0, 0, 0, 0]);
        retried_init.resize(1200, 0);
        packet::patch_length(&mut retried_init, len_at, 1200 - (len_at + 2));

        let conns_before = w0.connections.len();
        sock1.push_rx(retry_remote, retried_init);
        let _ = w1.poll(&mut cx);
        assert!(
            sock1.take_sent().is_empty(),
            "w1 forwarded retried Initial to w0"
        );
        let _ = w0.poll(&mut cx);
        assert_eq!(
            w0.connections.len(),
            conns_before + 1,
            "w0 validated forwarded Retry token and accepted connection"
        );
    });
}

#[test]
fn get_with_fin_omits_chunked_te_and_critical_uni_fin_closes() {
    run_rt(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let raw_head = Arc::new(Mutex::new(String::new()));
        let raw_head_srv = Arc::clone(&raw_head);
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                *raw_head_srv.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
                let _ = write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            }
        });

        let mut h = Harness::new(
            &format!("  proxy /check/* {upstream}"),
            MockBatchSocket::new(false),
        );
        h.establish_h3().await;
        let get = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/check/get"),
        ]);
        h.client.send_stream(0, &get, true);
        for _ in 0..20 {
            h.pump().await;
            if h.client.streams.get(&0).is_some_and(|(_, fin)| *fin) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (resp, fin) = h.client.streams.get(&0).expect("response on stream 0");
        assert!(*fin);
        assert_eq!(decode_h3_response_body(resp), b"ok");
        let head = raw_head.lock().unwrap().to_ascii_lowercase();
        assert!(head.starts_with("get /check/get http/1.1\r\n"), "{head}");
        assert!(
            !head.contains("transfer-encoding"),
            "H3 GET+FIN must not inject Transfer-Encoding: chunked: {head}"
        );

        h.client.send_stream(2, &[], true);
        h.pump().await;
        assert_eq!(
            h.client.closed,
            Some(code::CLOSED_CRITICAL_STREAM),
            "0-byte FIN on control stream must close with H3_CLOSED_CRITICAL_STREAM"
        );
    });

    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.pump().await;
        assert!(h.conn().quic.is_established());
        h.client.send_stream(2, &h3_control_settings(), true);
        h.pump().await;
        assert_eq!(
            h.client.closed,
            Some(code::CLOSED_CRITICAL_STREAM),
            "data+FIN on control stream must close with H3_CLOSED_CRITICAL_STREAM"
        );
    });
}

#[test]
fn send_backpressure_wakes_and_flushes_all_connections() {
    run_rt(async {
        let socket = MockBatchSocket::new(true);
        let mut h = Harness::new("", socket.clone());

        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
        assert!(!h.reactor.tx_queue.is_empty());
        assert!(h.reactor.tx_blocked);
        assert!(socket.take_sent().is_empty());

        wakes.0.store(0, Ordering::SeqCst);
        socket.unblock();
        assert!(wakes.0.load(Ordering::SeqCst) > 0, "reactor must wake");

        let _ = h.reactor.poll(&mut cx);
        let sent = socket.take_sent();
        assert!(
            !sent.is_empty(),
            "reactor flushed queued packets after unblock"
        );
        assert!(!h.reactor.tx_blocked);
    });
}

#[test]
fn graceful_shutdown_delivers_goaway_and_drains_inflight_response() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        h.server.begin_shutdown();
        h.pump().await;
        assert_eq!(h.client.closed, Some(code::NO_ERROR));
        assert_eq!(
            h.client.goaway_before_close,
            Some(0),
            "idle H3 connection must receive GOAWAY(0) before CONNECTION_CLOSE"
        );
    });

    run_rt(async {
        let body = vec![0x5a; 512 * 1024];
        let body_srv = body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let (head_sent_tx, head_sent_rx) = tokio::sync::oneshot::channel();
        let release_tail = Arc::new(Notify::new());
        let release_tail_srv = Arc::clone(&release_tail);
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if read_buf(&mut stream, &mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_srv.len()
                );
                write_all(&mut stream, head.as_bytes()).await.unwrap();
                write_all(&mut stream, &body_srv[..64 * 1024])
                    .await
                    .unwrap();
                let _ = head_sent_tx.send(());
                release_tail_srv.notified().await;
                let _ = write_all(&mut stream, &body_srv[64 * 1024..]).await;
            }
        });

        let mut h = Harness::new(
            &format!("  proxy /large/* {upstream}"),
            MockBatchSocket::new(false),
        );
        h.establish_h3().await;
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/large/body"),
        ]);
        h.client.send_stream(0, &req, true);
        for _ in 0..80 {
            h.pump().await;
            if h.client
                .streams
                .get(&0)
                .is_some_and(|(bytes, _)| !bytes.is_empty())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::timeout(Duration::from_secs(5), head_sent_rx)
            .await
            .expect("upstream sent initial head")
            .unwrap();
        h.server.begin_shutdown();
        h.pump().await;
        assert_eq!(
            h.client.closed, None,
            "must not send CONNECTION_CLOSE while response is still in flight"
        );
        release_tail.notify_one();
        for _ in 0..400 {
            h.pump().await;
            if h.client.closed.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(h.client.closed, Some(code::NO_ERROR));
        assert_eq!(h.client.goaway_before_close, Some(4));
        let (raw, fin) = h
            .client
            .stream0_at_close
            .as_ref()
            .expect("stream 0 arrived before close");
        assert!(*fin, "response FIN must arrive before CONNECTION_CLOSE");
        assert_eq!(decode_h3_response_body(raw), body);
    });
}

#[test]
fn backpressured_reset_stream_cancels_immediately() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        let mut payload = h3_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        payload.extend_from_slice(&h3_data(&vec![b'a'; 300 * 1024]));
        h.client.send_stream(0, &payload, false);
        let (_, waker) = counting_waker();
        while !h.client.actions.is_empty() {
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            for (_, datagram) in h.socket.take_sent() {
                h.client.receive(datagram);
            }
        }
        assert!(
            h.conn().paused.contains(&0),
            "stream 0 must be backpressure-paused before RESET_STREAM"
        );
        assert!(h.conn().requests.get(&0).unwrap().inbound >= INBOUND_LIMIT);
        let shared = Arc::clone(&h.conn().requests.get(&0).unwrap().shared);
        assert_eq!(shared.is_reset(), None);

        h.client.send_reset(0, code::REQUEST_CANCELLED);
        h.send_client_datagrams();
        let mut cx = Context::from_waker(&waker);
        let _ = h.reactor.poll(&mut cx);
        assert_eq!(
            shared.is_reset(),
            Some(code::REQUEST_CANCELLED),
            "backpressured RESET_STREAM must cancel handler immediately"
        );
        assert!(
            !h.conn().paused.contains(&0),
            "reset clears paused backpressure entry"
        );
    });
}

#[test]
fn early_reset_stream_before_headers_reclaims_max_streams() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        h.client.send_reset(0, code::REQUEST_CANCELLED);
        let partial = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        h.client
            .send_stream(4, &partial[..partial.len() - 1], false);
        h.pump().await;
        h.client.send_reset(4, code::REQUEST_CANCELLED);
        h.pump().await;

        assert!(h.client.resets.contains(&(0, code::REQUEST_CANCELLED)));
        assert!(h.client.resets.contains(&(4, code::REQUEST_CANCELLED)));
        assert!(
            h.client.max_streams_bidi.contains(&130),
            "both MAX_STREAMS slots must be reclaimed (128 -> 130): {:?}",
            h.client.max_streams_bidi
        );
    });
}

#[test]
fn connection_close_cancels_immediately_and_client_reset_echoes_code() {
    run_rt(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                let mut buf = Vec::new();
                while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {}
                let _ = closed_tx.send(());
            }
        });

        let mut h = Harness::new(
            &format!("  proxy /slow/* {upstream}"),
            MockBatchSocket::new(false),
        );
        h.establish_h3().await;
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/slow/hang"),
        ]);
        h.client.send_stream(0, &req, true);
        for _ in 0..40 {
            h.pump().await;
            if h.conn().requests.contains_key(&0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("upstream accepted request")
            .unwrap();
        let shared = Arc::clone(&h.conn().requests.get(&0).unwrap().shared);

        h.client.send_close(true, code::NO_ERROR);
        h.pump().await;
        assert!(matches!(h.conn().quic.state(), State::Draining { .. }));
        assert_eq!(
            shared.is_reset(),
            Some(code::REQUEST_CANCELLED),
            "active request must cancel immediately on CONNECTION_CLOSE"
        );
        tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("upstream closed immediately")
            .unwrap();
    });

    run_rt(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                while read_buf(&mut stream, &mut buf).await.unwrap_or(0) > 0 {}
            }
        });

        let mut h = Harness::new(
            &format!("  proxy /slow/* {upstream}"),
            MockBatchSocket::new(false),
        );
        h.establish_h3().await;
        let req = h3_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/slow/post"),
        ]);
        h.client.send_stream(0, &req, false);
        for _ in 0..20 {
            h.pump().await;
            if h.conn().requests.contains_key(&0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(h.conn().requests.contains_key(&0));

        h.client.send_reset(0, code::REQUEST_CANCELLED);
        for _ in 0..40 {
            h.pump().await;
            if !h.client.resets.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(h.client.resets, vec![(0, code::REQUEST_CANCELLED)]);
        let trace = h.conn().quic.trace().render();
        assert!(!trace.contains("h3 handler gave up"), "{trace}");
    });
}

#[test]
fn timer_waker_survives_blocked_send_without_50ms_stall() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        h.socket.state.lock().unwrap().blocked = true;
        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        // First trigger a blocked outbound transmit so `tx_blocked == true`.
        for _ in 0..4 {
            h.client.send_stream(0, &[], false);
            h.send_client_datagrams();
            assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
            if h.reactor.tx_blocked {
                break;
            }
        }
        assert!(h.reactor.tx_blocked, "socket send must be blocked");

        // Send another ack-eliciting packet while `tx_blocked == true` so a
        // transmit-cleared delayed-ACK timer is armed behind the blocked socket.
        h.client.send_stream(0, &[], false);
        h.send_client_datagrams();
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
        let before = h
            .conn()
            .quic
            .poll_timeout()
            .expect("short delayed-ACK timer armed");
        assert!(before.saturating_duration_since(Instant::now()) < Duration::from_millis(200));

        let wait = before.saturating_duration_since(Instant::now()) + Duration::from_millis(15);
        tokio::time::sleep(wait).await;
        assert!(wakes.0.load(Ordering::SeqCst) > 0, "initial Sleep fired");

        // Poll while socket stays blocked and transmit-cleared ACK timer is past due:
        // reactor must re-arm a short (~5ms, NOT 50ms!) fallback timer waker
        // without spinning or hanging.
        wakes.0.store(0, Ordering::SeqCst);
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
        assert!(h.reactor.sleep_armed);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            wakes.0.load(Ordering::SeqCst) > 0,
            "fallback timer waker must fire within ~5ms, not 50ms"
        );

        // Once unblocked, queued transmits and the pending ACK flush cleanly.
        h.socket.unblock();
        assert_eq!(h.reactor.poll(&mut cx), Poll::Pending);
        assert!(!h.reactor.tx_blocked);
        assert!(!h.socket.take_sent().is_empty());
    });
}

#[test]
fn draining_clears_unsent_datagram_and_stays_silent_after_unblock() {
    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        h.socket.state.lock().unwrap().blocked = true;
        let get = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        h.client.send_stream(0, &get, true);
        let (_, waker) = counting_waker();
        for _ in 0..40 {
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            if h.reactor.tx_queue.has_for_conn(0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(h.reactor.tx_queue.has_for_conn(0));
        assert!(h.socket.take_sent().is_empty());

        h.client.send_close(true, code::NO_ERROR);
        h.send_client_datagrams();
        let mut cx = Context::from_waker(&waker);
        let _ = h.reactor.poll(&mut cx);
        assert!(matches!(h.conn().quic.state(), State::Draining { .. }));
        assert!(!h.reactor.tx_queue.has_for_conn(0));

        h.socket.unblock();
        let _ = h.reactor.poll(&mut cx);
        assert!(
            h.socket.take_sent().is_empty(),
            "Draining connection must transmit 0 packets after unblock"
        );
    });

    run_rt(async {
        let mut h = Harness::new("", MockBatchSocket::new(false));
        h.establish_h3().await;
        h.socket.state.lock().unwrap().blocked = true;
        let get = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        h.client.send_stream(0, &get, true);
        let (_, waker) = counting_waker();
        for _ in 0..40 {
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            if h.reactor.tx_queue.has_for_conn(0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(h.reactor.tx_queue.has_for_conn(0));

        h.client.send_stream(2, &[], true);
        h.send_client_datagrams();
        let mut cx = Context::from_waker(&waker);
        let _ = h.reactor.poll(&mut cx);
        assert!(matches!(h.conn().quic.state(), State::Closing { .. }));

        h.socket.unblock();
        let _ = h.reactor.poll(&mut cx);
        let sent = h.socket.take_sent();
        assert_eq!(sent.len(), 1, "only CONNECTION_CLOSE should be sent");
        h.client.receive(sent[0].1.clone());
        assert_eq!(h.client.closed, Some(code::CLOSED_CRITICAL_STREAM));
        assert!(!h.client.streams.contains_key(&0));
    });
}

#[test]
fn tight_flow_control_partial_writes_deliver_over_1_mib_with_trailers() {
    run_rt(async {
        const TOTAL: usize = 1_100_000;
        let expected: Vec<u8> = (0..TOTAL)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let upstream_body = expected.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                if read_buf(&mut stream, &mut req).await.unwrap() == 0 {
                    return;
                }
            }
            let head = b"HTTP/1.1 200 OK\r\n\
                Content-Type: application/octet-stream\r\n\
                X-Mixed-Header: Val\r\n\
                Connection: keep-alive\r\n\
                Transfer-Encoding: chunked\r\n\
                Trailer: Grpc-Status, X-Checksum\r\n\r\n";
            write_all(&mut stream, head).await.unwrap();
            let chunk_sizes = [48usize, 64, 4_000, 16_384, 65_536, 131_072];
            let mut pos = 0;
            let mut step = 0;
            while pos < upstream_body.len() {
                let size = chunk_sizes[step % chunk_sizes.len()].min(upstream_body.len() - pos);
                step += 1;
                let prefix = format!("{size:x}\r\n");
                write_all(&mut stream, prefix.as_bytes()).await.unwrap();
                write_all(&mut stream, &upstream_body[pos..pos + size])
                    .await
                    .unwrap();
                write_all(&mut stream, b"\r\n").await.unwrap();
                pos += size;
            }
            write_all(
                &mut stream,
                b"0\r\nGrpc-Status: 0\r\nX-Checksum: sha256=ok\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let mut stream_max: u64 = 4 * 1024;
        let mut conn_max: u64 = 8 * 1024;
        let mut h = Harness::with_window(
            &format!("  proxy /bulk {upstream}"),
            MockBatchSocket::new(false),
            conn_max,
            stream_max,
        );
        h.establish_h3().await;
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/bulk"),
        ]);
        h.client.send_stream(0, &req, true);

        let (_, waker) = counting_waker();
        let mut partial_observations = 0usize;
        let mut completed = false;
        for _ in 0..8000 {
            tokio::task::yield_now().await;
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            if let Some(out) = h.conn().outgoing.get(&0)
                && let Some((front, drained)) = out.chunks.front()
                && *drained > 0
                && front.len() <= *drained
            {
                partial_observations += 1;
            }
            let sent = h.socket.take_sent();
            let had_sent = !sent.is_empty();
            for (_, datagram) in sent {
                h.client.receive(datagram);
            }
            let (seen, fin) = h
                .client
                .streams
                .get(&0)
                .map_or((0usize, false), |(b, f)| (b.len(), *f));
            if fin {
                completed = true;
                break;
            }
            let seen_u64 = seen as u64;
            if seen_u64 + 1024 >= stream_max {
                stream_max = seen_u64 + 3_073;
                conn_max = conn_max.max(stream_max + 4 * 1024);
                h.client.send_flow_credit(0, stream_max, conn_max);
            }
            if !had_sent && h.client.actions.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        if !completed {
            server_task.abort();
            let _ = server_task.await;
            panic!("1.1 MiB H3 response must finish cleanly");
        }
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("upstream server task must finish promptly")
            .unwrap();
        assert!(partial_observations >= 10);

        let (wire, fin) = h.client.streams.get(&0).expect("stream 0 received");
        assert!(*fin);
        let mut reader = FrameReader::default();
        reader.push(wire);
        let mut head_fields = None;
        let mut trailer_fields = None;
        let mut body = Vec::with_capacity(TOTAL);
        while let Some(item) = reader
            .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
            .unwrap()
        {
            match item {
                Item::Frame {
                    ty: kind::HEADERS,
                    payload,
                } => {
                    let mut list = caph_http::hpack::FieldList::default();
                    qpack::decode(&payload, 64 * 1024, &mut list).unwrap();
                    let pairs: Vec<(Vec<u8>, Vec<u8>)> =
                        list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                    if head_fields.is_none() {
                        head_fields = Some(pairs);
                    } else {
                        trailer_fields = Some(pairs);
                    }
                }
                Item::Data(chunk) => body.extend_from_slice(&chunk),
                _ => {}
            }
        }
        assert!(reader.at_boundary());
        let head_fields = head_fields.unwrap();
        assert!(head_fields.contains(&(b":status".to_vec(), b"200".to_vec())));
        assert!(head_fields.contains(&(
            b"content-type".to_vec(),
            b"application/octet-stream".to_vec(),
        )));
        assert!(head_fields.contains(&(b"x-mixed-header".to_vec(), b"Val".to_vec())));
        assert!(
            !head_fields
                .iter()
                .any(|(n, _)| n == b"connection" || n == b"transfer-encoding")
        );
        assert_eq!(body, expected);
        assert_eq!(
            trailer_fields.unwrap(),
            [
                (b"grpc-status".to_vec(), b"0".to_vec()),
                (b"x-checksum".to_vec(), b"sha256=ok".to_vec()),
            ]
        );
        assert!(h.conn().outgoing.is_empty());
    });
}

#[test]
fn extended_connect_idle_timeout_finishes_cleanly_with_h3_no_error() {
    run_rt(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                if read_buf(&mut sock, &mut head).await.unwrap() == 0 {
                    return;
                }
            }
            let text = String::from_utf8_lossy(&head);
            let key = text
                .lines()
                .find_map(|l| {
                    let (n, v) = l.split_once(':')?;
                    n.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .expect("upstream received synthetic Sec-WebSocket-Key");
            let accept = crate::websocket::accept_for(key.as_bytes());
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            write_all(&mut sock, reply.as_bytes()).await.unwrap();
            let mut payload = Vec::new();
            while payload.len() < 4 {
                if read_buf(&mut sock, &mut payload).await.unwrap() == 0 {
                    return;
                }
            }
            write_all(&mut sock, &payload).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let route =
            format!("  proxy /ws {upstream} {{\n    timeout {{\n      idle 80ms\n    }}\n  }}");
        let mut h =
            Harness::with_window(&route, MockBatchSocket::new(false), 256 * 1024, 64 * 1024);
        h.establish_h3().await;

        let mut req = h3_headers(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/ws"),
            ("sec-websocket-version", "13"),
        ]);
        h3s::data_header(4, &mut req);
        req.extend_from_slice(b"ping");
        h.client.send_stream(0, &req, false);

        let (_, waker) = counting_waker();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            tokio::task::yield_now().await;
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            for (_, datagram) in h.socket.take_sent() {
                h.client.receive(datagram);
            }
            let fin = h.client.streams.get(&0).is_some_and(|(_, f)| *f);
            let stopped = h.client.stop_sendings.iter().any(|(id, _)| *id == 0);
            if fin && stopped {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        up_task.abort();

        assert!(h.client.resets.is_empty());
        assert!(h.client.stop_sendings.contains(&(0, code::NO_ERROR)));
        let (wire, fin) = h.client.streams.get(&0).expect("stream 0 received");
        assert!(*fin);
        let (headers, body) = super::decode_h3_response(wire);
        assert_eq!(
            headers.get(":status").map(Vec::as_slice),
            Some(&["200".to_string()][..])
        );
        assert_eq!(body, b"ping");
    });
}

#[test]
fn incomplete_headers_expire_at_read_header_with_request_incomplete() {
    run_rt(async {
        let mut h = Harness::with_config(
            "  timeouts {\n    readHeader 120ms\n    idle 10s\n  }",
            "",
            MockBatchSocket::new(false),
            256 * 1024,
            64 * 1024,
        );
        h.establish_h3().await;
        h.client
            .send_stream(0, &[kind::HEADERS as u8, 60, 0x00], false);
        h.pump().await;
        assert!(h.client.resets.is_empty());

        tokio::time::sleep(Duration::from_millis(160)).await;
        h.pump().await;

        assert!(h.client.resets.contains(&(0, code::REQUEST_INCOMPLETE)));
        assert!(
            h.client
                .stop_sendings
                .contains(&(0, code::REQUEST_INCOMPLETE))
        );
    });
}

#[test]
fn zero_window_slow_reader_with_pings_closes_with_excessive_load() {
    run_rt(async {
        let mut h = Harness::with_config(
            "  timeouts {\n    idle 10s\n    bodyIdle 400ms\n    minBodyRate 4KiB/s\n  }",
            "",
            MockBatchSocket::new(false),
            256 * 1024,
            0,
        );
        h.establish_h3().await;
        let req = h3_headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/hello"),
        ]);
        h.client.send_stream(0, &req, true);
        h.pump().await;

        let started = Instant::now();
        let (_, waker) = counting_waker();
        while h.client.closed.is_none() && started.elapsed() < Duration::from_secs(2) {
            h.client.send_ping();
            h.send_client_datagrams();
            let mut cx = Context::from_waker(&waker);
            let _ = h.reactor.poll(&mut cx);
            for (_, datagram) in h.socket.take_sent() {
                h.client.receive(datagram);
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(h.client.closed, Some(code::EXCESSIVE_LOAD));
        assert!(started.elapsed() < Duration::from_secs(1));
    });
}

#[test]
fn flush_outgoing_shared_chunk_handles_exact_room_boundaries_fin_and_single_drain() {
    run_rt(async {
        let payload: Arc<[u8]> = Arc::from(
            (0..20_000usize)
                .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8)
                .collect::<Vec<_>>(),
        );
        let mut expected_wire = Vec::new();
        h3s::data_header(payload.len(), &mut expected_wire);
        let prefix_len = expected_wire.len();
        assert_eq!(prefix_len, 5);
        expected_wire.extend_from_slice(&payload);

        let rooms: [usize; 6] = [
            0,
            1,
            prefix_len - 1,
            prefix_len,
            prefix_len + 1,
            prefix_len + 100,
        ];

        for &initial_room in &rooms {
            let mut h = Harness::with_window("", MockBatchSocket::new(false), 16 << 20, 16 << 20);
            h.establish_h3().await;

            let stream_id = 0u64;
            h.client.send_stream(stream_id, &[], false);
            h.pump().await;
            assert_eq!(
                h.conn_mut()
                    .quic
                    .streams()
                    .send_room(stream_id, SEND_BUFFER),
                Some(SEND_BUFFER)
            );

            let filler_len = SEND_BUFFER - initial_room;
            if filler_len > 0 {
                let filler = vec![0x5a; filler_len];
                assert!(h.conn_mut().quic.streams().write(stream_id, &filler));
            }
            assert_eq!(
                h.conn_mut()
                    .quic
                    .streams()
                    .send_room(stream_id, SEND_BUFFER),
                Some(initial_room)
            );

            let shared = Arc::new(Shared::default());
            shared.queued.store(payload.len(), Ordering::SeqCst);
            h.conn_mut().requests.insert(
                stream_id,
                Request {
                    shared: Arc::clone(&shared),
                    inbound: 0,
                    finished: false,
                },
            );
            let drained_flag = Arc::new(AtomicUsize::new(0));
            let waiter_shared = Arc::clone(&shared);
            let waiter_flag = Arc::clone(&drained_flag);
            let drain_waiter = tokio::spawn(async move {
                waiter_shared.drained.notified().await;
                waiter_flag.fetch_add(1, Ordering::SeqCst);
            });
            tokio::task::yield_now().await;

            let now = Instant::now();
            h.conn_mut().apply(
                Command::Data {
                    stream: stream_id,
                    data: PayloadChunk::from_shared(Arc::clone(&payload)),
                },
                now,
            );
            h.conn_mut().apply(
                Command::End {
                    stream: stream_id,
                    trailers: PackedFields::new(),
                },
                now,
            );
            h.conn_mut().flush_outgoing();

            let out = h
                .conn()
                .outgoing
                .get(&stream_id)
                .expect("chunk still pending after partial room");
            assert!(out.fin, "room={initial_room}: FIN must wait for body");
            assert_eq!(out.chunks.len(), 1);
            assert_eq!(
                out.chunks[0].0.len(),
                prefix_len + payload.len() - initial_room
            );
            if initial_room == prefix_len {
                assert_eq!(out.chunks[0].0.as_slice(), payload.as_ref());
            } else if initial_room == prefix_len + 1 {
                assert_eq!(out.chunks[0].0.as_slice(), &payload[1..]);
            }
            assert_eq!(shared.queued.load(Ordering::SeqCst), payload.len());
            tokio::task::yield_now().await;
            assert_eq!(drained_flag.load(Ordering::SeqCst), 0);

            h.reactor.mark_dirty(0);
            let (_, waker) = counting_waker();
            let mut got_fin = false;
            for _ in 0..4000 {
                h.send_client_datagrams();
                let mut cx = Context::from_waker(&waker);
                let _ = h.reactor.poll(&mut cx);
                for (_, datagram) in h.socket.take_sent() {
                    h.client.receive(datagram);
                }
                if h.client
                    .streams
                    .get(&stream_id)
                    .is_some_and(|(_, fin)| *fin)
                {
                    got_fin = true;
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(got_fin, "room={initial_room}: client must receive FIN");
            tokio::time::timeout(Duration::from_secs(1), drain_waiter)
                .await
                .expect("drain notification fired")
                .unwrap();
            assert_eq!(drained_flag.load(Ordering::SeqCst), 1);
            assert_eq!(shared.queued.load(Ordering::SeqCst), 0);
            assert!(h.conn().outgoing.is_empty());

            let (wire, fin) = h.client.streams.get(&stream_id).unwrap();
            assert!(*fin);
            assert_eq!(wire.len(), filler_len + expected_wire.len());
            assert_eq!(&wire[filler_len..], expected_wire.as_slice());
        }
    });
}

#[test]
fn h3_small_inbound_data_coalesces_and_one_byte_flood_closes_excessive_load() {
    run_rt(async {
        // 1. Slow consumer receiving many small DATA frames across separate QUIC
        // packets coalesces chunks under INBOUND_COALESCE_CHUNK instead of
        // allocating one VecDeque entry per frame.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let _up_hold = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            // Hold upstream open without reading so handler buffers inbound body.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let route = format!("  proxy /upload {upstream}");
        let mut h = Harness::with_window(&route, MockBatchSocket::new(false), 1 << 20, 1 << 20);
        h.establish_h3().await;

        let req = h3_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/upload"),
        ]);
        h.client.send_stream(0, &req, false);
        h.pump().await;

        // Park the request's inbound queue directly on the reactor by swapping in
        // a detached Shared that is not drained, then feed 100 separate 100-byte
        // DATA frames across 100 separate QUIC packets.
        let parked = Arc::new(Shared::default());
        h.conn_mut().requests.get_mut(&0).unwrap().shared = Arc::clone(&parked);

        let mut frame_100 = Vec::new();
        h3s::data_header(100, &mut frame_100);
        frame_100.extend_from_slice(&[b'z'; 100]);
        for _ in 0..100 {
            h.client.send_stream(0, &frame_100, false);
            h.pump().await;
        }
        {
            let inbound = parked.inbound.lock().unwrap();
            let total_bytes: usize = inbound.chunks.iter().map(Vec::len).sum();
            assert_eq!(total_bytes, 10_000);
            assert_eq!(
                inbound.chunks.len(),
                1,
                "100 separate 100 B DATA frames must coalesce into one <= 16 KiB chunk, got {}",
                inbound.chunks.len()
            );
        }

        // 2. Sending thousands of 1-byte DATA frames in a single burst trips
        // H3_EXCESSIVE_LOAD without stalling the reactor.
        let mut h2 = Harness::with_window(&route, MockBatchSocket::new(false), 1 << 20, 1 << 20);
        h2.establish_h3().await;
        let mut flood = h3_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "h3.test"),
            (":path", "/upload"),
        ]);
        for _ in 0..2_000 {
            flood.extend_from_slice(&[kind::DATA as u8, 1, b'a']);
        }
        h2.client.send_stream(0, &flood, false);
        h2.pump().await;
        assert_eq!(h2.client.closed, Some(code::EXCESSIVE_LOAD));
    });
}
