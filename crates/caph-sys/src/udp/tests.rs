//! ABI layout, dual-stack `SO_REUSEPORT`, batched `recvmmsg`/`sendmmsg`, and
//! `UDP_SEGMENT` GSO loopback tests for [`crate::udp`].

use std::{
    ffi::{c_int, c_void},
    io,
    mem::{align_of, offset_of, size_of},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

use super::*;

unsafe extern "C" {
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
}

fn get_int_sockopt(fd: RawFd, level: c_int, name: c_int) -> io::Result<i32> {
    let mut val = 0i32;
    let mut len = size_of::<i32>() as u32;
    // SAFETY: `val` is writable and `len` matches its exact byte size.
    let rc = unsafe { getsockopt(fd, level, name, (&mut val as *mut i32).cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(len as usize, size_of::<i32>());
    Ok(val)
}

fn drain_packets(fd: RawFd, expected: usize) -> Vec<(Vec<u8>, SocketAddr, bool)> {
    let mut slots: Vec<UdpRxSlot> = (0..MAX_UDP_BATCH).map(|_| UdpRxSlot::new(4096)).collect();
    let mut out = Vec::with_capacity(expected);
    let deadline = Instant::now() + Duration::from_secs(2);
    while out.len() < expected && Instant::now() < deadline {
        match recvmmsg_batch(fd, &mut slots) {
            Ok(n) => {
                for slot in &slots[..n] {
                    out.push((slot.payload().to_vec(), slot.from, slot.truncated));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(err) => panic!("unexpected recvmmsg_batch error: {err}"),
        }
    }
    out
}

#[test]
fn abi_layouts_and_linux_constants() {
    // Constants verified against Linux UAPI headers (x86_64 and aarch64).
    assert_eq!(ffi::AF_INET, 2);
    assert_eq!(ffi::AF_INET6, 10);
    assert_eq!(ffi::SOL_SOCKET, 1);
    assert_eq!(ffi::SO_SNDBUF, 7);
    assert_eq!(ffi::SO_RCVBUF, 8);
    assert_eq!(ffi::SO_REUSEPORT, 15);
    assert_eq!(ffi::IPPROTO_IP, 0);
    assert_eq!(ffi::IP_MTU_DISCOVER, 10);
    assert_eq!(ffi::IP_PMTUDISC_DO, 2);
    assert_eq!(ffi::IPPROTO_IPV6, 41);
    assert_eq!(ffi::IPV6_MTU_DISCOVER, 23);
    assert_eq!(ffi::IPV6_PMTUDISC_DO, 2);
    assert_eq!(ffi::SOL_UDP, 17);
    assert_eq!(ffi::UDP_SEGMENT, 103);
    assert_eq!(ffi::MSG_TRUNC, 0x20);
    assert_eq!(ffi::MSG_DONTWAIT, 0x40);
    assert_eq!(ffi::EPERM, 1);
    assert_eq!(ffi::EINTR, 4);
    assert_eq!(ffi::EIO, 5);
    assert_eq!(ffi::EINVAL, 22);
    assert_eq!(ffi::EMSGSIZE, 90);
    assert_eq!(ffi::ENOPROTOOPT, 92);

    // struct iovec: 16 bytes, align 8
    assert_eq!(size_of::<ffi::Iovec>(), 16);
    assert_eq!(align_of::<ffi::Iovec>(), 8);
    assert_eq!(offset_of!(ffi::Iovec, iov_base), 0);
    assert_eq!(offset_of!(ffi::Iovec, iov_len), 8);

    // struct msghdr: 56 bytes, align 8
    assert_eq!(size_of::<ffi::Msghdr>(), 56);
    assert_eq!(align_of::<ffi::Msghdr>(), 8);
    assert_eq!(offset_of!(ffi::Msghdr, msg_name), 0);
    assert_eq!(offset_of!(ffi::Msghdr, msg_namelen), 8);
    assert_eq!(offset_of!(ffi::Msghdr, msg_iov), 16);
    assert_eq!(offset_of!(ffi::Msghdr, msg_iovlen), 24);
    assert_eq!(offset_of!(ffi::Msghdr, msg_control), 32);
    assert_eq!(offset_of!(ffi::Msghdr, msg_controllen), 40);
    assert_eq!(offset_of!(ffi::Msghdr, msg_flags), 48);

    // struct mmsghdr: 64 bytes, align 8
    assert_eq!(size_of::<ffi::Mmsghdr>(), 64);
    assert_eq!(align_of::<ffi::Mmsghdr>(), 8);
    assert_eq!(offset_of!(ffi::Mmsghdr, msg_hdr), 0);
    assert_eq!(offset_of!(ffi::Mmsghdr, msg_len), 56);

    // struct cmsghdr: 16 bytes, align 8; CMSG_LEN(2) = 18, CMSG_SPACE(2) = 24
    assert_eq!(size_of::<ffi::Cmsghdr>(), 16);
    assert_eq!(align_of::<ffi::Cmsghdr>(), 8);
    assert_eq!(offset_of!(ffi::Cmsghdr, cmsg_len), 0);
    assert_eq!(offset_of!(ffi::Cmsghdr, cmsg_level), 8);
    assert_eq!(offset_of!(ffi::Cmsghdr, cmsg_type), 12);
    assert_eq!(ffi::cmsg_len(2), 18);
    assert_eq!(ffi::cmsg_space(2), 24);
    assert_eq!(size_of::<ffi::UdpSegmentCmsg>(), 24);
    assert_eq!(align_of::<ffi::UdpSegmentCmsg>(), 8);
    assert_eq!(offset_of!(ffi::UdpSegmentCmsg, hdr), 0);
    assert_eq!(offset_of!(ffi::UdpSegmentCmsg, segment_size), 16);

    // struct sockaddr_in: 16 bytes, align 4
    assert_eq!(size_of::<ffi::SockaddrIn>(), 16);
    assert_eq!(align_of::<ffi::SockaddrIn>(), 4);
    assert_eq!(offset_of!(ffi::SockaddrIn, sin_family), 0);
    assert_eq!(offset_of!(ffi::SockaddrIn, sin_port), 2);
    assert_eq!(offset_of!(ffi::SockaddrIn, sin_addr), 4);
    assert_eq!(offset_of!(ffi::SockaddrIn, sin_zero), 8);

    // struct sockaddr_in6: 28 bytes, align 4
    assert_eq!(size_of::<ffi::SockaddrIn6>(), 28);
    assert_eq!(align_of::<ffi::SockaddrIn6>(), 4);
    assert_eq!(offset_of!(ffi::SockaddrIn6, sin6_family), 0);
    assert_eq!(offset_of!(ffi::SockaddrIn6, sin6_port), 2);
    assert_eq!(offset_of!(ffi::SockaddrIn6, sin6_flowinfo), 4);
    assert_eq!(offset_of!(ffi::SockaddrIn6, sin6_addr), 8);
    assert_eq!(offset_of!(ffi::SockaddrIn6, sin6_scope_id), 24);

    // SockaddrStorage holds both sockaddr_in and sockaddr_in6 with 8-byte alignment
    assert!(size_of::<ffi::SockaddrStorage>() >= size_of::<ffi::SockaddrIn6>());
    assert_eq!(align_of::<ffi::SockaddrStorage>(), 8);
}

#[test]
fn error_classification_helpers() {
    for code in [ffi::EIO, ffi::ENOPROTOOPT] {
        let err = io::Error::from_raw_os_error(code);
        assert!(
            is_gso_permanent_err(&err),
            "errno {code} must match permanent GSO error"
        );
        assert!(!is_gso_transient_err(&err));
        assert!(is_gso_unsupported_err(&err));
        assert!(!is_emsgsize(&err), "errno {code} must not match EMSGSIZE");
    }
    for code in [ffi::EINVAL, ffi::EPERM] {
        let err = io::Error::from_raw_os_error(code);
        assert!(
            is_gso_transient_err(&err),
            "errno {code} must match per-burst transient GSO error"
        );
        assert!(!is_gso_permanent_err(&err));
        assert!(is_gso_unsupported_err(&err));
        assert!(!is_emsgsize(&err), "errno {code} must not match EMSGSIZE");
    }

    let emsgsize = io::Error::from_raw_os_error(ffi::EMSGSIZE);
    assert!(is_emsgsize(&emsgsize));
    assert!(!is_gso_permanent_err(&emsgsize));
    assert!(!is_gso_transient_err(&emsgsize));
    assert!(!is_gso_unsupported_err(&emsgsize));

    for code in [ffi::EINTR, 9 /* EBADF */, 11 /* EAGAIN */] {
        let err = io::Error::from_raw_os_error(code);
        assert!(!is_gso_permanent_err(&err));
        assert!(!is_gso_transient_err(&err));
        assert!(!is_gso_unsupported_err(&err));
        assert!(!is_emsgsize(&err));
    }
    let custom = io::Error::other("non-os");
    assert!(!is_gso_permanent_err(&custom));
    assert!(!is_gso_transient_err(&custom));
    assert!(!is_gso_unsupported_err(&custom));
    assert!(!is_emsgsize(&custom));

    // set_udp_pmtu_discover enables DF on an already-bound IPv4 socket.
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    set_udp_pmtu_discover(v4.as_raw_fd(), false).unwrap();
    if let Ok(mtu) = get_int_sockopt(v4.as_raw_fd(), ffi::IPPROTO_IP, ffi::IP_MTU_DISCOVER) {
        assert_eq!(mtu, ffi::IP_PMTUDISC_DO);
    }
}

#[test]
fn bind_udp_dual_stack_reuseport_shares_port_and_sets_buffers() {
    let sock1 =
        match bind_udp_dual_stack_reuseport(0, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, true) {
            Ok(sock) => sock,
            Err(_) => return, // host without IPv6
        };
    let port = sock1.local_addr().unwrap().port();
    let sock2 =
        bind_udp_dual_stack_reuseport(port, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, true)
            .expect("second SO_REUSEPORT socket must bind the same UDP port");
    assert_eq!(sock2.local_addr().unwrap().port(), port);

    for sock in [&sock1, &sock2] {
        let fd = sock.as_raw_fd();
        assert_eq!(
            get_int_sockopt(fd, ffi::SOL_SOCKET, ffi::SO_REUSEPORT).unwrap(),
            1,
            "SO_REUSEPORT enabled"
        );
        let rcvbuf = get_int_sockopt(fd, ffi::SOL_SOCKET, ffi::SO_RCVBUF).unwrap();
        let sndbuf = get_int_sockopt(fd, ffi::SOL_SOCKET, ffi::SO_SNDBUF).unwrap();
        assert!(rcvbuf > 0, "SO_RCVBUF must be positive");
        assert!(sndbuf > 0, "SO_SNDBUF must be positive");

        // Linux doubles requested buffer sizes up to 2 * sysctl max.
        if let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            && let Ok(max) = text.trim().parse::<i32>()
        {
            let expected = DEFAULT_UDP_BUF_SIZE.min(max).saturating_mul(2);
            assert!(
                rcvbuf >= expected,
                "SO_RCVBUF {rcvbuf} < expected {expected}"
            );
        }
        if let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
            && let Ok(max) = text.trim().parse::<i32>()
        {
            let expected = DEFAULT_UDP_BUF_SIZE.min(max).saturating_mul(2);
            assert!(
                sndbuf >= expected,
                "SO_SNDBUF {sndbuf} < expected {expected}"
            );
        }

        if let Ok(v6_mtu) = get_int_sockopt(fd, ffi::IPPROTO_IPV6, ffi::IPV6_MTU_DISCOVER) {
            assert_eq!(v6_mtu, ffi::IPV6_PMTUDISC_DO);
        }
        if let Ok(v4_mtu) = get_int_sockopt(fd, ffi::IPPROTO_IP, ffi::IP_MTU_DISCOVER) {
            assert_eq!(v4_mtu, ffi::IP_PMTUDISC_DO);
        }
    }

    // A non-reuseport bind on the same port must fail with AddrInUse.
    let conflict =
        bind_udp_dual_stack_reuseport(port, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, false)
            .expect_err("non-reuseport bind must fail while SO_REUSEPORT sockets hold the port");
    assert_eq!(conflict.kind(), io::ErrorKind::AddrInUse);

    // Dropping both sockets frees the UDP port immediately (no TIME_WAIT).
    drop(sock1);
    drop(sock2);
    let rebound =
        bind_udp_dual_stack_reuseport(port, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, false)
            .expect("closed UDP port must rebind immediately without SO_REUSEADDR");
    assert_eq!(rebound.local_addr().unwrap().port(), port);
    drop(rebound);

    // Legacy bind_udp_dual_stack keeps SO_REUSEPORT disabled and raises SO_SNDBUF.
    let plain = bind_udp_dual_stack(0, 1 << 20).unwrap();
    assert_eq!(
        get_int_sockopt(plain.as_raw_fd(), ffi::SOL_SOCKET, ffi::SO_REUSEPORT).unwrap(),
        0
    );
    assert!(get_int_sockopt(plain.as_raw_fd(), ffi::SOL_SOCKET, ffi::SO_SNDBUF).unwrap() > 0);
}

#[test]
fn sendmmsg_and_recvmmsg_ipv4_round_trip_and_would_block() {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender_addr = sender.local_addr().unwrap();
    let receiver_addr = receiver.local_addr().unwrap();

    // Empty slices return Ok(0) without touching the fd.
    assert_eq!(recvmmsg_batch(receiver.as_raw_fd(), &mut []).unwrap(), 0);
    assert_eq!(sendmmsg_batch(sender.as_raw_fd(), false, &[]).unwrap(), 0);

    // Empty socket returns WouldBlock immediately even though `receiver` is blocking.
    let mut rx_slots = vec![UdpRxSlot::new(4096); 16];
    let err = recvmmsg_batch(receiver.as_raw_fd(), &mut rx_slots).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    // Multi-packet batch including a zero-length datagram.
    let payloads: [&[u8]; 6] = [
        b"packet-0",
        b"",
        b"packet-2-longer-payload",
        b"p3",
        b"packet-4",
        b"packet-5-end",
    ];
    let tx_slots: Vec<UdpTxSlot<'_>> = payloads
        .iter()
        .map(|&data| UdpTxSlot::plain(receiver_addr, data))
        .collect();
    let sent = sendmmsg_batch(sender.as_raw_fd(), false, &tx_slots).unwrap();
    assert_eq!(sent, payloads.len());

    let got = drain_packets(receiver.as_raw_fd(), payloads.len());
    assert_eq!(got.len(), payloads.len());
    for (i, (data, from, truncated)) in got.iter().enumerate() {
        assert_eq!(data.as_slice(), payloads[i]);
        assert_eq!(*from, sender_addr);
        assert!(!truncated);
    }

    // Socket is drained again -> WouldBlock.
    assert_eq!(
        recvmmsg_batch(receiver.as_raw_fd(), &mut rx_slots)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );

    // Truncation detection when receive slot buffer is smaller than datagram.
    let big = [0x5Au8; 64];
    assert_eq!(
        sendmmsg_batch(
            sender.as_raw_fd(),
            false,
            &[UdpTxSlot::plain(receiver_addr, &big)],
        )
        .unwrap(),
        1
    );
    let mut tiny = [UdpRxSlot::new(16)];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match recvmmsg_batch(receiver.as_raw_fd(), &mut tiny) {
            Ok(n) => {
                assert_eq!(n, 1);
                assert_eq!(tiny[0].len, 16);
                assert_eq!(tiny[0].payload(), &[0x5Au8; 16]);
                assert!(tiny[0].truncated);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    // Batch larger than MAX_UDP_BATCH is capped cleanly to MAX_UDP_BATCH.
    let oversized_tx = vec![UdpTxSlot::plain(receiver_addr, b"x"); MAX_UDP_BATCH + 6];
    let sent = sendmmsg_batch(sender.as_raw_fd(), false, &oversized_tx).unwrap();
    assert_eq!(sent, MAX_UDP_BATCH);
    let got = drain_packets(receiver.as_raw_fd(), MAX_UDP_BATCH);
    assert_eq!(got.len(), MAX_UDP_BATCH);
}

#[test]
fn sendmmsg_and_recvmmsg_dual_stack_ipv6_and_ipv4_mapped() {
    let server =
        match bind_udp_dual_stack_reuseport(0, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, false) {
            Ok(sock) => sock,
            Err(_) => return, // host without IPv6
        };
    let server_port = server.local_addr().unwrap().port();
    let v4_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v6_client = UdpSocket::bind("[::1]:0").unwrap();
    let v4_client_addr = v4_client.local_addr().unwrap();
    let v6_client_addr = v6_client.local_addr().unwrap();

    // Both IPv4 and IPv6 clients send bursts to the dual-stack server.
    let server_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, server_port));
    let server_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, server_port, 0, 0));
    assert_eq!(
        sendmmsg_batch(
            v4_client.as_raw_fd(),
            false,
            &[
                UdpTxSlot::plain(server_v4, b"v4-one"),
                UdpTxSlot::plain(server_v4, b"v4-two"),
            ],
        )
        .unwrap(),
        2
    );
    assert_eq!(
        sendmmsg_batch(
            v6_client.as_raw_fd(),
            true,
            &[
                UdpTxSlot::plain(server_v6, b"v6-one"),
                UdpTxSlot::plain(server_v6, b"v6-two"),
            ],
        )
        .unwrap(),
        2
    );

    let received = drain_packets(server.as_raw_fd(), 4);
    assert_eq!(received.len(), 4);
    let mut mapped_v4_from = None;
    let mut native_v6_from = None;
    for (payload, from, truncated) in &received {
        assert!(!truncated);
        if payload.starts_with(b"v4-") {
            assert!(from.ip().to_canonical().is_ipv4());
            assert_eq!(from.port(), v4_client_addr.port());
            mapped_v4_from = Some(*from);
        } else {
            assert!(payload.starts_with(b"v6-"));
            assert_eq!(*from, v6_client_addr);
            native_v6_from = Some(*from);
        }
    }
    let mapped_v4_from = mapped_v4_from.expect("received IPv4-mapped datagrams");
    let native_v6_from = native_v6_from.expect("received IPv6 datagrams");

    // Dual-stack server replies in one sendmmsg_batch using:
    // 1) raw SocketAddr::V4 (auto-mapped to ::ffff:127.0.0.1),
    // 2) already-mapped SocketAddr::V6(::ffff:127.0.0.1), and
    // 3) native SocketAddr::V6(::1).
    let replies = [
        UdpTxSlot::plain(v4_client_addr, b"reply-raw-v4"),
        UdpTxSlot::plain(mapped_v4_from, b"reply-mapped-v4"),
        UdpTxSlot::plain(native_v6_from, b"reply-native-v6"),
    ];
    assert_eq!(
        sendmmsg_batch(server.as_raw_fd(), true, &replies).unwrap(),
        3
    );

    let v4_got = drain_packets(v4_client.as_raw_fd(), 2);
    let v4_payloads: Vec<&[u8]> = v4_got.iter().map(|(p, _, _)| p.as_slice()).collect();
    assert_eq!(
        v4_payloads,
        vec![b"reply-raw-v4".as_slice(), b"reply-mapped-v4"]
    );

    let v6_got = drain_packets(v6_client.as_raw_fd(), 1);
    assert_eq!(v6_got.len(), 1);
    assert_eq!(v6_got[0].0.as_slice(), b"reply-native-v6");
}

#[test]
fn sendmmsg_udp_segment_gso_loopback() {
    let run_case = |sender_fd: RawFd, dual_stack_v6: bool, receiver_fd: RawFd, to: SocketAddr| {
        // 3 x 1200 B equal segments in a single GSO slot.
        let mut equal_burst = Vec::with_capacity(3 * 1200);
        equal_burst.extend_from_slice(&[0xA1u8; 1200]);
        equal_burst.extend_from_slice(&[0xB2u8; 1200]);
        equal_burst.extend_from_slice(&[0xC3u8; 1200]);

        match sendmmsg_batch(
            sender_fd,
            dual_stack_v6,
            &[UdpTxSlot::gso(to, &equal_burst, 1200)],
        ) {
            Ok(n) => {
                assert_eq!(n, 1);
                let got = drain_packets(receiver_fd, 3);
                assert_eq!(got.len(), 3, "GSO must split into 3 x 1200 B datagrams");
                assert_eq!(got[0].0.as_slice(), &[0xA1u8; 1200]);
                assert_eq!(got[1].0.as_slice(), &[0xB2u8; 1200]);
                assert_eq!(got[2].0.as_slice(), &[0xC3u8; 1200]);
            }
            Err(err) => {
                assert!(
                    is_gso_unsupported_err(&err),
                    "unexpected non-GSO error on UDP_SEGMENT send: {err}"
                );
                return;
            }
        }

        // 2 x 1200 B full segments + 1 x 500 B trailing short segment.
        let mut tail_burst = Vec::with_capacity(2 * 1200 + 500);
        tail_burst.extend_from_slice(&[0x11u8; 1200]);
        tail_burst.extend_from_slice(&[0x22u8; 1200]);
        tail_burst.extend_from_slice(&[0x33u8; 500]);

        let sent = sendmmsg_batch(
            sender_fd,
            dual_stack_v6,
            &[UdpTxSlot::gso(to, &tail_burst, 1200)],
        )
        .expect("UDP_SEGMENT with shorter final segment must succeed once GSO works");
        assert_eq!(sent, 1);
        let got = drain_packets(receiver_fd, 3);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0.as_slice(), &[0x11u8; 1200]);
        assert_eq!(got[1].0.as_slice(), &[0x22u8; 1200]);
        assert_eq!(got[2].0.as_slice(), &[0x33u8; 500]);
    };

    // IPv4 loopback GSO test.
    let v4_tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v4_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    run_case(
        v4_tx.as_raw_fd(),
        false,
        v4_rx.as_raw_fd(),
        v4_rx.local_addr().unwrap(),
    );

    // Dual-stack IPv6 loopback GSO test (both native ::1 and IPv4-mapped 127.0.0.1).
    if let Ok(v6_tx) =
        bind_udp_dual_stack_reuseport(0, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, false)
        && let Ok(v6_rx) =
            bind_udp_dual_stack_reuseport(0, DEFAULT_UDP_BUF_SIZE, DEFAULT_UDP_BUF_SIZE, false)
    {
        let rx_port = v6_rx.local_addr().unwrap().port();
        run_case(
            v6_tx.as_raw_fd(),
            true,
            v6_rx.as_raw_fd(),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, rx_port, 0, 0)),
        );
        run_case(
            v6_tx.as_raw_fd(),
            true,
            v6_rx.as_raw_fd(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, rx_port)),
        );
    }
}
