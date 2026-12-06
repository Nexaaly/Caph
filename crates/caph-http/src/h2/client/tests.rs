//! In-memory client/server exchanges plus hostile server frames. No socket or
//! proxy driver is involved, so failures identify the protocol state machine.

use std::time::Instant;

use super::*;
use crate::h2::server;
use hostile::hostile_ready;

fn fields(pairs: &[(&str, &str)]) -> FieldList {
    let mut f = FieldList::default();
    for &(n, v) in pairs {
        f.push(n.as_bytes(), v.as_bytes());
    }
    f
}

fn request(extra: &[(&str, &str)]) -> FieldList {
    let mut f = fields(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/"),
    ]);
    for &(n, v) in extra {
        f.push(n.as_bytes(), v.as_bytes());
    }
    f
}

fn raw(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame::write_header(&mut bytes, payload.len(), kind, flags, id);
    bytes.extend_from_slice(payload);
    bytes
}

fn pair() -> (Connection, server::Connection) {
    let mut c = Connection::new(Config::default());
    let mut s = server::Connection::new(server::Config::default());
    exchange(&mut c, &mut s);
    (c, s)
}

fn exchange(c: &mut Connection, s: &mut server::Connection) {
    for _ in 0..1000 {
        c.flush();
        s.flush();
        let a = c.take_output();
        let b = std::mem::take(s.output());
        if a.is_empty() && b.is_empty() {
            return;
        }
        if !a.is_empty() {
            assert_eq!(
                s.recv(&a, Instant::now()),
                a.len(),
                "server: {:?}",
                s.failure()
            );
        }
        if !b.is_empty() {
            assert_eq!(c.recv(&b), Ok(b.len()), "client: {:?}", c.failure());
        }
    }
    panic!("exchange did not quiesce");
}

fn one_request(s: &mut server::Connection) -> u32 {
    loop {
        match s.poll_event() {
            Some(server::Event::Request { stream, .. }) => return stream,
            Some(_) => continue,
            None => panic!("no request"),
        }
    }
}

#[test]
fn get_without_body() {
    let (mut c, mut s) = pair();
    let id = c.open(&request(&[]), true).unwrap();
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), id);
    assert!(s.send_response(id, 200, std::iter::empty(), true));
    s.app_done(id);
    exchange(&mut c, &mut s);
    assert!(
        matches!(c.poll_event(), Some(Event::Response { stream, status: 200, end_stream: true, .. }) if stream == id)
    );
    c.app_done(id);
    assert!(c.is_idle());
}

#[test]
fn post_larger_than_both_initial_windows() {
    let (mut c, mut s) = pair();
    let f = fields(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/upload"),
    ]);
    let id = c.open(&f, false).unwrap();
    let body: Vec<u8> = (0..1_300_000).map(|n| (n % 251) as u8).collect();
    assert!(c.queue_data(id, body.clone()));
    assert!(c.queue_end(id, None));
    let mut received = Vec::new();
    let mut ended = false;
    for _ in 0..500 {
        exchange(&mut c, &mut s);
        while let Some(event) = s.poll_event() {
            match event {
                server::Event::Request { stream, .. } => assert_eq!(stream, id),
                server::Event::Data { stream, data } => {
                    received.extend_from_slice(&data);
                    s.release(stream, data.len());
                }
                server::Event::End { stream, .. } => {
                    assert_eq!(stream, id);
                    ended = true;
                }
                _ => {}
            }
        }
        if ended {
            break;
        }
    }
    assert!(ended);
    assert_eq!(received, body);
    assert!(s.send_response(id, 204, std::iter::empty(), true));
    s.app_done(id);
    exchange(&mut c, &mut s);
    c.app_done(id);
    assert!(c.is_idle());
}

#[test]
fn grpc_data_and_trailers_and_trailers_only() {
    let (mut c, mut s) = pair();
    let f = fields(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/Svc/Call"),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
    ]);
    let a = c.open(&f, false).unwrap();
    assert!(c.queue_data(a, vec![0, 0, 0, 0, 1, 42]));
    assert!(c.queue_end(a, None));
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), a);
    while let Some(event) = s.poll_event() {
        if let server::Event::Data { stream, data } = event {
            s.release(stream, data.len());
        }
    }
    assert!(s.send_response(
        a,
        200,
        [(b"content-type".as_slice(), b"application/grpc".as_slice())].into_iter(),
        false
    ));
    assert!(s.queue_data(a, vec![0, 0, 0, 0, 1, 99]));
    assert!(s.queue_end(
        a,
        [(b"grpc-status".as_slice(), b"0".as_slice())].into_iter()
    ));
    exchange(&mut c, &mut s);
    let mut got_data = false;
    let mut got_trailers = false;
    while let Some(event) = c.poll_event() {
        match event {
            Event::Response {
                status: 200,
                end_stream: false,
                ..
            } => {}
            Event::Data { stream, data } => {
                assert_eq!(data, [0, 0, 0, 0, 1, 99]);
                c.release(stream, data.len());
                got_data = true;
            }
            Event::End { trailers, .. } => {
                assert_eq!(trailers, vec![(b"grpc-status".to_vec(), b"0".to_vec())]);
                got_trailers = true;
            }
            _ => {}
        }
    }
    assert!(got_data && got_trailers);
    s.app_done(a);
    c.app_done(a);

    let b = c.open(&f, true).unwrap();
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), b);
    assert!(
        s.send_response(
            b,
            200,
            [
                (b"content-type".as_slice(), b"application/grpc".as_slice()),
                (b"grpc-status".as_slice(), b"0".as_slice())
            ]
            .into_iter(),
            true
        )
    );
    s.app_done(b);
    exchange(&mut c, &mut s);
    assert!(
        matches!(c.poll_event(), Some(Event::Response { stream, end_stream: true, fields, .. })
        if stream == b && fields.iter().any(|(n,v)| n == b"grpc-status" && v == b"0"))
    );
    c.app_done(b);
}

#[test]
fn concurrent_limit_and_reopened_slot() {
    let (mut c, mut s) = pair();
    let mut ids = Vec::new();
    for _ in 0..128 {
        ids.push(c.open(&request(&[]), true).unwrap());
    }
    assert_eq!(c.open(&request(&[]), true), Err(OpenError::ConcurrentLimit));
    exchange(&mut c, &mut s);
    while s.poll_event().is_some() {}
    let first = ids[0];
    assert!(s.send_response(first, 200, std::iter::empty(), true));
    s.app_done(first);
    exchange(&mut c, &mut s);
    while c.poll_event().is_some() {}
    assert_eq!(
        c.open(&request(&[]), true),
        Err(OpenError::ConcurrentLimit),
        "app still owns slot"
    );
    c.app_done(first);
    assert!(c.open(&request(&[]), true).is_ok());
}

#[test]
fn settings_initial_window_changes_an_open_stream() {
    let (mut c, mut s) = pair();
    let id = c.open(&request(&[]), false).unwrap();
    c.queue_data(id, vec![7; 90_000]);
    c.queue_end(id, None);
    // Shrink before the queued body is flushed, then increase it.
    let mut settings = Vec::new();
    frame::settings(&mut settings, &[(setting::INITIAL_WINDOW_SIZE, 0)]);
    assert_eq!(c.recv(&settings), Ok(settings.len()));
    c.flush();
    assert!(c.poll_event().is_none());
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), id);
    settings.clear();
    frame::settings(&mut settings, &[(setting::INITIAL_WINDOW_SIZE, 100_000)]);
    assert_eq!(c.recv(&settings), Ok(settings.len()));
    let mut received = 0;
    for _ in 0..50 {
        exchange(&mut c, &mut s);
        while let Some(event) = s.poll_event() {
            match event {
                server::Event::Data { stream, data } => {
                    received += data.len();
                    s.release(stream, data.len());
                }
                server::Event::End { stream, .. } => assert_eq!(stream, id),
                _ => {}
            }
        }
        if received == 90_000 {
            break;
        }
    }
    assert_eq!(received, 90_000);
}

#[test]
fn continuation_block_round_trip() {
    let (mut c, mut s) = pair();
    let id = c.open(&request(&[]), true).unwrap();
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), id);
    let large = "z".repeat(40_000);
    assert!(s.send_response(
        id,
        200,
        [(b"x-large".as_slice(), large.as_bytes())].into_iter(),
        true
    ));
    let bytes = std::mem::take(s.output());
    assert_eq!(
        FrameHeader::parse(bytes[..9].try_into().unwrap()).kind,
        frame::HEADERS
    );
    let first = FrameHeader::parse(bytes[..9].try_into().unwrap());
    let second_at = 9 + first.length as usize;
    assert_eq!(
        FrameHeader::parse(bytes[second_at..second_at + 9].try_into().unwrap()).kind,
        frame::CONTINUATION
    );
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(
        matches!(c.poll_event(), Some(Event::Response { fields, .. }) if fields[0].1 == large.as_bytes())
    );
}

#[test]
fn outbound_trailers_are_encoded_after_body() {
    let (mut c, mut s) = pair();
    let id = c.open(&request(&[]), false).unwrap();
    assert!(c.queue_data(id, b"abc".to_vec()));
    assert!(c.queue_end(id, Some(&fields(&[("x-checksum", "yes")]))));
    exchange(&mut c, &mut s);
    assert_eq!(one_request(&mut s), id);
    assert!(matches!(s.poll_event(), Some(server::Event::Data { data, .. }) if data == b"abc"));
    assert!(
        matches!(s.poll_event(), Some(server::Event::End { trailers, .. }) if trailers == b"x-checksum: yes\r\n")
    );
}

#[test]
fn invalid_outbound_fields_and_lengths_do_not_consume_an_id() {
    let (mut c, _) = pair();
    for bad in [
        request(&[("connection", "close")]),
        request(&[("te", "gzip")]),
        request(&[("host", "different.test")]),
        request(&[("X-Bad", "x")]),
        request(&[("content-length", "1")]),
    ] {
        assert!(matches!(
            c.open(&bad, true),
            Err(OpenError::InvalidFields(_))
        ));
    }
    let mut bad_pseudo = request(&[]);
    bad_pseudo.push(b":status", b"200");
    assert!(matches!(
        c.open(&bad_pseudo, true),
        Err(OpenError::InvalidFields(_))
    ));
    let mut posted = fields(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/"),
        ("content-length", "2"),
    ]);
    let id = c.open(&posted, false).unwrap();
    assert_eq!(id, 1);
    assert!(!c.queue_data(id, b"abc".to_vec()));
    assert!(c.queue_data(id, b"a".to_vec()));
    assert!(!c.queue_end(id, None));
    assert!(c.queue_data(id, b"b".to_vec()));
    assert!(c.queue_end(id, None));
    posted.clear();
}

#[test]
fn uppercase_response_field_is_a_stream_error() {
    let (mut c, id) = hostile_ready();
    // HPACK static index 8 is :status 200, then an unindexed literal X: y.
    let bytes = raw(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        id,
        &[0x88, 0x00, 0x01, b'X', 0x01, b'y'],
    );
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Reset {
            code: ErrorCode::Protocol,
            ..
        })
    ));
}

#[test]
fn field_block_limit_is_checked_before_hpack_decode() {
    let cfg = Config {
        max_field_block: 4,
        ..Config::default()
    };
    let mut c = Connection::new(cfg);
    let mut initial = Vec::new();
    frame::settings(&mut initial, &[]);
    c.recv(&initial).unwrap();
    let id = c.open(&request(&[]), true).unwrap();
    let bytes = raw(frame::HEADERS, 0, id, &[0x88, 0x00, 0x01, b'x']);
    c.recv(&bytes).unwrap();
    let flood = raw(frame::CONTINUATION, frame::END_HEADERS, id, &[0; 5]);
    assert_eq!(c.recv(&flood).unwrap_err().code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn server_enable_push_may_be_zero_but_nothing_else() {
    // RFC 9113 section 6.5.2: "if a server does include a value, it MUST be 0".
    let mut bytes = Vec::new();
    frame::settings(&mut bytes, &[(setting::ENABLE_PUSH, 0)]);
    assert_eq!(
        Connection::new(Config::default()).recv(&bytes),
        Ok(bytes.len())
    );
    for value in [1, 2] {
        let mut c = Connection::new(Config::default());
        let mut bytes = Vec::new();
        frame::settings(&mut bytes, &[(setting::ENABLE_PUSH, value)]);
        assert_eq!(
            c.recv(&bytes).unwrap_err().code,
            ErrorCode::Protocol,
            "{value}"
        );
    }
}

#[test]
fn stream_window_overflow_resets_only_that_stream() {
    let (mut c, id) = hostile_ready();
    let bytes = raw(frame::WINDOW_UPDATE, 0, id, &0x7fff_ffffu32.to_be_bytes());
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Reset {
            code: ErrorCode::FlowControl,
            ..
        })
    ));
    assert!(c.failure().is_none());
}

#[test]
fn interim_response_then_final_response() {
    let (mut c, id) = hostile_ready();
    let mut encoder = Encoder::new();
    let mut bytes = Vec::new();
    for (status, end) in [(b"103".as_slice(), false), (b"200".as_slice(), true)] {
        let mut block = Vec::new();
        encoder.encode([(b":status".as_slice(), status)].into_iter(), &mut block);
        frame::headers(&mut bytes, id, &block, end, 16_384);
    }
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Interim { status: 103, .. })
    ));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Response {
            status: 200,
            end_stream: true,
            ..
        })
    ));
}

#[test]
fn ping_is_answered_and_settings_are_acked() {
    let mut c = Connection::new(Config::default());
    c.take_output();
    let mut settings = Vec::new();
    frame::settings(
        &mut settings,
        &[
            (setting::HEADER_TABLE_SIZE, 0),
            (setting::MAX_FRAME_SIZE, 32_768),
            (setting::MAX_HEADER_LIST_SIZE, 1024),
        ],
    );
    assert_eq!(c.recv(&settings), Ok(settings.len()));
    assert_eq!(c.peer_max_header_list(), Some(1024));
    let ack = c.take_output();
    assert_eq!(
        FrameHeader::parse(ack[..9].try_into().unwrap()).flags,
        frame::ACK
    );
    let ping = raw(frame::PING, 0, 0, b"12345678");
    assert_eq!(c.recv(&ping), Ok(ping.len()));
    let answer = c.take_output();
    assert_eq!(
        FrameHeader::parse(answer[..9].try_into().unwrap()).kind,
        frame::PING
    );
    assert_eq!(&answer[9..], b"12345678");
}

#[test]
fn resets_and_goaway_retryability() {
    let (mut c, mut s) = pair();
    let a = c.open(&request(&[]), true).unwrap();
    let b = c.open(&request(&[]), true).unwrap();
    exchange(&mut c, &mut s);
    while s.poll_event().is_some() {}
    s.reset(a, ErrorCode::Cancel);
    exchange(&mut c, &mut s);
    assert!(
        matches!(c.poll_event(), Some(Event::Reset { stream, code: ErrorCode::Cancel }) if stream == a)
    );
    c.app_done(a);
    c.reset(b, ErrorCode::Cancel);
    exchange(&mut c, &mut s);
    assert!(matches!(s.poll_event(), Some(server::Event::Reset { stream, .. }) if stream == b));
    c.app_done(b);
    let c_id = c.open(&request(&[]), true).unwrap();
    let d = c.open(&request(&[]), true).unwrap();
    let mut go = Vec::new();
    frame::goaway(&mut go, c_id, ErrorCode::NoError);
    assert_eq!(c.recv(&go), Ok(go.len()));
    assert!(
        matches!(c.poll_event(), Some(Event::GoAway { last_stream, .. }) if last_stream == c_id)
    );
    assert!(
        matches!(c.poll_event(), Some(Event::Reset { stream, code: ErrorCode::RefusedStream }) if stream == d)
    );
    assert_eq!(c.open(&request(&[]), true), Err(OpenError::GoAway));
}

#[test]
fn in_flight_frames_after_client_reset_are_ignored_before_app_done() {
    let (mut c, mut s) = pair();
    let id = c.open(&request(&[]), true).unwrap();
    exchange(&mut c, &mut s);
    while s.poll_event().is_some() {}
    // Client resets stream before app_done; server already had DATA in flight.
    c.reset(id, ErrorCode::Cancel);
    c.take_output();
    let data = raw(frame::DATA, 0, id, b"in-flight");
    for _ in 0..10 {
        assert_eq!(c.recv(&data), Ok(data.len()));
    }
    assert!(
        c.take_output().is_empty(),
        "must not emit RST_STREAM for frames on a stream we reset"
    );
    assert!(c.failure().is_none());
    c.app_done(id);
}

#[test]
fn response_control_bytes_are_rejected_and_continuation_flood_stopped() {
    let mut c = Connection::new(Config::default());
    let mut settings = Vec::new();
    frame::settings(&mut settings, &[]);
    c.recv(&settings).unwrap();
    let id = c.open(&request(&[]), true).unwrap();
    c.take_output();
    let mut enc = crate::hpack::Encoder::new();
    let mut block = Vec::new();
    enc.encode(
        [(&b":status"[..], &b"200"[..]), (b"x-bad", b"a\x0bb")].into_iter(),
        &mut block,
    );
    let hdr = raw(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        id,
        &block,
    );
    c.recv(&hdr).unwrap();
    assert!(matches!(
        c.poll_event(),
        Some(Event::Reset { stream, code: ErrorCode::Protocol }) if stream == id
    ));
    c.app_done(id);

    let id2 = c.open(&request(&[]), true).unwrap();
    c.recv(&raw(frame::HEADERS, 0, id2, &[])).unwrap();
    let mut err = None;
    for _ in 0..40 {
        if let Err(e) = c.recv(&raw(frame::CONTINUATION, 0, id2, &[])) {
            err = Some(e.code);
            break;
        }
    }
    assert_eq!(err, Some(ErrorCode::EnhanceYourCalm));
}

mod hostile;
