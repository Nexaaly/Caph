//! HTTP/3 connection tests over crafted stream bytes.

use super::*;

fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut section = Vec::new();
    qpack::encode(
        fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
        &mut section,
    );
    let mut out = Vec::new();
    frame::write_headers(&mut out, &section);
    out
}

fn data(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    data_header(bytes.len(), &mut out);
    out.extend_from_slice(bytes);
    out
}

const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "a.test"),
    (":path", "/"),
];

fn post(length: Option<&str>) -> Vec<u8> {
    let mut fields = vec![
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "a.test"),
        (":path", "/up"),
    ];
    if let Some(n) = length {
        fields.push(("content-length", n));
    }
    headers(&fields)
}

fn events(conn: &mut Connection) -> Vec<Event> {
    std::iter::from_fn(|| conn.poll_event()).collect()
}

fn actions(conn: &mut Connection) -> Vec<Action> {
    std::iter::from_fn(|| conn.poll_action()).collect()
}

/// A client control stream (ID 2) with SETTINGS, so the connection is live.
fn connection() -> Connection {
    let mut conn = Connection::new(Config::default());
    let mut control = vec![stream_type::CONTROL as u8];
    frame::write_settings(
        &mut control,
        &[(setting::MAX_FIELD_SECTION_SIZE, 1 << 16), (0x21, 7)],
    );
    conn.recv(2, &control, false).unwrap();
    conn
}

#[test]
fn a_bodiless_request_ends_with_its_headers() {
    let mut conn = connection();
    conn.recv(0, &headers(GET), true).unwrap();
    let events = events(&mut conn);
    let [
        Event::Request {
            stream: 0,
            request,
            end_stream: true,
        },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(request.head.method(), b"GET");
    assert_eq!(request.head.target(), b"/");
}

#[test]
fn a_body_streams_through_with_trailers() {
    let mut conn = connection();
    let mut bytes = post(None);
    bytes.extend(data(b"hello "));
    bytes.extend(data(b"world"));
    bytes.extend(headers(&[("x-checksum", "abc")]));
    // Byte by byte, then the end.
    for b in &bytes {
        conn.recv(0, &[*b], false).unwrap();
    }
    conn.recv(0, &[], true).unwrap();
    let events = events(&mut conn);
    assert!(matches!(
        &events[0],
        Event::Request {
            end_stream: false,
            ..
        }
    ));
    let body: Vec<u8> = events
        .iter()
        .filter_map(|e| match e {
            Event::Data { data, .. } => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(body, b"hello world");
    assert!(
        matches!(events.last(), Some(Event::End { trailers, .. }) if trailers == b"x-checksum: abc\r\n")
    );
}

#[test]
fn content_length_must_match_the_data() {
    for (length, body) in [("3", &b"four"[..]), ("5", b"four")] {
        let mut conn = connection();
        let mut bytes = post(Some(length));
        bytes.extend(data(body));
        conn.recv(0, &bytes, true).unwrap();
        assert_eq!(
            actions(&mut conn),
            [Action::Abort {
                stream: 0,
                code: code::MESSAGE_ERROR
            }]
        );
        assert!(matches!(
            events(&mut conn).last(),
            Some(Event::Reset {
                code: code::MESSAGE_ERROR,
                ..
            })
        ));
    }
}

#[test]
fn frame_order_violations_close_the_connection() {
    let mut conn = connection();
    assert_eq!(
        conn.recv(0, &data(b"x"), false).unwrap_err().code,
        code::FRAME_UNEXPECTED,
        "DATA first"
    );
    let mut conn = connection();
    let mut bytes = headers(GET);
    bytes.extend(headers(&[("x-a", "1")]));
    bytes.extend(headers(&[("x-b", "2")]));
    assert_eq!(
        conn.recv(0, &bytes, false).unwrap_err().code,
        code::FRAME_UNEXPECTED,
        "HEADERS after trailers"
    );
    let mut conn = connection();
    let mut bytes = headers(GET);
    frame::write_settings(&mut bytes, &[]);
    assert_eq!(
        conn.recv(0, &bytes, false).unwrap_err().code,
        code::FRAME_UNEXPECTED,
        "SETTINGS on a request"
    );
    let mut conn = connection();
    let mut bytes = post(None);
    bytes.extend_from_slice(&[kind::DATA as u8, 10, 1, 2]);
    assert_eq!(
        conn.recv(0, &bytes, true).unwrap_err().code,
        code::FRAME_ERROR,
        "truncated DATA"
    );
}

#[test]
fn incomplete_and_malformed_requests_are_stream_errors() {
    let mut conn = connection();
    conn.recv(0, &[], true).unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::Abort {
            stream: 0,
            code: code::REQUEST_INCOMPLETE
        }]
    );
    let mut conn = connection();
    conn.recv(4, &headers(&[(":method", "GET"), (":path", "/")]), true)
        .unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::Abort {
            stream: 4,
            code: code::MESSAGE_ERROR
        }],
        "no :scheme"
    );
    let mut conn = connection();
    conn.recv(
        8,
        &headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("transfer-encoding", "chunked"),
        ]),
        true,
    )
    .unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::Abort {
            stream: 8,
            code: code::MESSAGE_ERROR
        }],
        "connection-specific"
    );
    assert!(events(&mut conn).is_empty(), "nothing reached a handler");
}

#[test]
fn oversized_field_sections_get_431() {
    let mut conn = Connection::new(Config {
        max_field_section_size: 200,
    });
    let long = "x".repeat(300);
    let mut fields = GET.to_vec();
    fields.push(("x-long", &long));
    conn.recv(0, &headers(&fields), true).unwrap();
    let actions = actions(&mut conn);
    let Action::Write {
        stream: 0,
        data,
        fin: true,
    } = &actions[0]
    else {
        panic!("{actions:?}");
    };
    let mut reader = FrameReader::default();
    reader.push(data);
    let Some(Item::Frame {
        ty: kind::HEADERS,
        payload,
    }) = reader.next(1024, H3Error::new(0, "")).unwrap()
    else {
        panic!()
    };
    let mut decoded = FieldList::default();
    qpack::decode(&payload, 1024, &mut decoded).unwrap();
    assert_eq!(decoded.iter().next(), Some((&b":status"[..], &b"431"[..])));
    assert_eq!(
        actions[1],
        Action::StopReading {
            stream: 0,
            code: code::NO_ERROR
        }
    );
}

#[test]
fn control_stream_rules() {
    let settings = |extra: &[(u64, u64)]| {
        let mut control = vec![stream_type::CONTROL as u8];
        frame::write_settings(&mut control, extra);
        control
    };
    let mut conn = Connection::new(Config::default());
    let mut control = vec![stream_type::CONTROL as u8];
    frame::write_goaway(&mut control, 0);
    assert_eq!(
        conn.recv(2, &control, false).unwrap_err().code,
        code::MISSING_SETTINGS
    );
    let mut conn = Connection::new(Config::default());
    let mut control = settings(&[]);
    frame::write_settings(&mut control, &[]);
    assert_eq!(
        conn.recv(2, &control, false).unwrap_err().code,
        code::FRAME_UNEXPECTED,
        "second SETTINGS"
    );
    let mut conn = Connection::new(Config::default());
    assert_eq!(
        conn.recv(2, &settings(&[(6, 1), (6, 2)]), false)
            .unwrap_err()
            .code,
        code::SETTINGS_ERROR
    );
    let mut conn = Connection::new(Config::default());
    assert_eq!(
        conn.recv(2, &settings(&[(0x4, 65_535)]), false)
            .unwrap_err()
            .code,
        code::SETTINGS_ERROR,
        "HTTP/2 setting"
    );
    let mut conn = connection();
    assert_eq!(
        conn.recv(6, &settings(&[]), false).unwrap_err().code,
        code::STREAM_CREATION_ERROR,
        "second control"
    );
    let mut conn = connection();
    assert_eq!(
        conn.recv(2, &[], true).unwrap_err().code,
        code::CLOSED_CRITICAL_STREAM
    );
    let mut conn = connection();
    assert_eq!(
        conn.on_reset(2, 0, Instant::now()).unwrap_err().code,
        code::CLOSED_CRITICAL_STREAM
    );
    let mut conn = connection();
    let mut goaway = Vec::new();
    frame::write_goaway(&mut goaway, 10);
    frame::write_goaway(&mut goaway, 11);
    assert_eq!(
        conn.recv(2, &goaway, false).unwrap_err().code,
        code::ID_ERROR,
        "GOAWAY grew"
    );
}

#[test]
fn other_unidirectional_streams() {
    let mut conn = connection();
    conn.recv(6, &[0x21, 1, 2, 3], false).unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::StopReading {
            stream: 6,
            code: code::STREAM_CREATION_ERROR
        }]
    );
    conn.recv(6, &[4, 5], true).unwrap();
    assert_eq!(
        conn.recv(10, &[stream_type::PUSH as u8, 0], false)
            .unwrap_err()
            .code,
        code::STREAM_CREATION_ERROR
    );
    let mut conn = connection();
    conn.recv(10, &[stream_type::QPACK_ENCODER as u8, 0x20], false)
        .unwrap();
    conn.recv(14, &[stream_type::QPACK_DECODER as u8, 0x44], false)
        .unwrap();
    assert_eq!(
        conn.recv(10, &[0xc1, 0x01, b'x'], false).unwrap_err().code,
        qpack::code::ENCODER_STREAM_ERROR
    );
}

#[test]
fn goaway_rejects_later_requests() {
    let mut conn = connection();
    conn.open_control(3, 5);
    let opened = actions(&mut conn);
    let [
        Action::Write {
            stream: 3,
            data,
            fin: false,
        },
    ] = &opened[..]
    else {
        panic!("{opened:?}");
    };
    assert_eq!(data[0], stream_type::CONTROL as u8);
    assert_eq!(data[1], kind::SETTINGS as u8);
    conn.recv(0, &headers(GET), true).unwrap();
    assert_eq!(conn.shutdown(), Some(4));
    conn.recv(4, &headers(GET), true).unwrap();
    let actions = actions(&mut conn);
    assert!(
        matches!(&actions[0], Action::Write { stream: 3, .. }),
        "the GOAWAY frame"
    );
    assert_eq!(
        actions[1],
        Action::Abort {
            stream: 4,
            code: code::REQUEST_REJECTED
        }
    );
    assert_eq!(conn.shutdown(), Some(4), "never grows");
}

#[test]
fn stop_sending_cancels_a_running_handler() {
    let mut conn = connection();
    conn.recv(0, &headers(GET), true).unwrap();
    events(&mut conn);
    conn.on_stop_sending(0, code::REQUEST_CANCELLED, Instant::now())
        .unwrap();
    assert!(matches!(
        events(&mut conn).as_slice(),
        [Event::Reset {
            stream: 0,
            code: code::REQUEST_CANCELLED
        }]
    ));
    conn.on_stop_sending(0, code::REQUEST_CANCELLED, Instant::now())
        .unwrap();
    assert!(events(&mut conn).is_empty(), "cancelled once");
}

#[test]
fn a_request_stopped_before_it_is_read_never_starts() {
    // STOP_SENDING and the request often arrive in one packet; the transport
    // hands over the STOP_SENDING first.
    let mut conn = connection();
    conn.on_stop_sending(0, code::REQUEST_CANCELLED, Instant::now())
        .unwrap();
    conn.recv(0, &headers(GET), true).unwrap();
    assert!(
        events(&mut conn).is_empty(),
        "no handler for an unwanted response"
    );
}

#[test]
fn rapid_cancelling_exhausts_the_budget() {
    // CVE-2023-44487's pattern over HTTP/3: open, cancel, repeat.
    let mut conn = connection();
    let now = Instant::now();
    let mut error = None;
    for i in 0..(CANCEL_BURST as u64 + 1) {
        let stream = i * 4;
        if let Err(e) = conn.on_stop_sending(stream, code::REQUEST_CANCELLED, now) {
            error = Some((i, e.code));
            break;
        }
    }
    assert_eq!(error, Some((CANCEL_BURST as u64, code::EXCESSIVE_LOAD)));
    // An ordinary client cancelling within the rate never notices.
    let mut conn = connection();
    for i in 0..1000u64 {
        conn.recv(i * 4, &headers(GET), true).unwrap();
        let at = now + std::time::Duration::from_millis(i * 25); // 40 per second
        conn.on_stop_sending(i * 4, code::REQUEST_CANCELLED, at)
            .unwrap();
    }
}

#[test]
fn a_reset_reaches_a_running_handler() {
    let mut conn = connection();
    conn.recv(0, &post(None), false).unwrap();
    conn.on_reset(0, code::REQUEST_CANCELLED, Instant::now())
        .unwrap();
    let events = events(&mut conn);
    assert!(matches!(
        events.last(),
        Some(Event::Reset {
            stream: 0,
            code: code::REQUEST_CANCELLED
        })
    ));
    conn.recv(0, &data(b"late"), true).unwrap();
}

#[test]
fn responses_encode_with_lowercase_names_and_no_connection_fields() {
    let mut out = Vec::new();
    encode_response(
        200,
        [
            (&b"Content-Type"[..], &b"text/plain"[..]),
            (b"Connection", b"close"),
        ],
        &mut out,
    );
    let mut reader = FrameReader::default();
    reader.push(&out);
    let Some(Item::Frame { payload, .. }) = reader.next(1024, H3Error::new(0, "")).unwrap() else {
        panic!()
    };
    let mut decoded = FieldList::default();
    qpack::decode(&payload, 1024, &mut decoded).unwrap();
    let fields: Vec<(&[u8], &[u8])> = decoded.iter().collect();
    assert_eq!(
        fields,
        [
            (&b":status"[..], &b"200"[..]),
            (b"content-type", b"text/plain")
        ]
    );
}

#[test]
fn trailing_headers_still_enforce_content_length() {
    let mut conn = connection();
    conn.recv(0, &post(Some("100")), false).unwrap();
    events(&mut conn);
    let mut body = data(b"short");
    body.extend_from_slice(&headers(&[("x-t", "1")]));
    conn.recv(0, &body, true).unwrap();
    assert!(
        actions(&mut conn).iter().any(|a| matches!(
            a,
            Action::Abort {
                stream: 0,
                code: code::MESSAGE_ERROR
            }
        )),
        "trailing HEADERS must not bypass short Content-Length"
    );
}

#[test]
fn zero_length_data_frame_before_headers_is_unexpected() {
    let mut conn = connection();
    let err = conn.recv(0, &[0x00, 0x00], false).unwrap_err();
    assert_eq!(err.code, code::FRAME_UNEXPECTED);
}

#[test]
fn stopping_server_control_stream_is_critical_error() {
    let mut conn = connection();
    conn.open_control(3, 0);
    let err = conn
        .on_stop_sending(3, code::NO_ERROR, Instant::now())
        .unwrap_err();
    assert_eq!(err.code, code::CLOSED_CRITICAL_STREAM);
}

#[test]
fn get_with_fin_has_end_stream_and_no_chunked_transfer_encoding() {
    let mut conn = connection();
    conn.recv(0, &headers(GET), true).unwrap();
    let events = events(&mut conn);
    let [
        Event::Request {
            stream: 0,
            request,
            end_stream: true,
        },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(request.head.header(b"transfer-encoding"), None);
    assert_eq!(request.head.framing(), crate::h1::Framing::None);
}

#[test]
fn critical_uni_streams_closing_with_data_and_fin_or_bare_fin_fail() {
    // Control stream closed in the same chunk as its type + SETTINGS.
    let mut conn = Connection::new(Config::default());
    let mut control = vec![stream_type::CONTROL as u8];
    frame::write_settings(&mut control, &[]);
    assert_eq!(
        conn.recv(2, &control, true).unwrap_err().code,
        code::CLOSED_CRITICAL_STREAM
    );

    // QPACK encoder and decoder streams closing with data+FIN or 0-byte FIN
    // (RFC 9204 section 4.2).
    let mut conn = connection();
    assert_eq!(
        conn.recv(6, &[stream_type::QPACK_ENCODER as u8], true)
            .unwrap_err()
            .code,
        code::CLOSED_CRITICAL_STREAM
    );
    let mut conn = connection();
    conn.recv(6, &[stream_type::QPACK_DECODER as u8], false)
        .unwrap();
    assert_eq!(
        conn.recv(6, &[], true).unwrap_err().code,
        code::CLOSED_CRITICAL_STREAM
    );
}

#[test]
fn reset_before_complete_headers_emits_reset_and_spends_cancel_budget() {
    let now = Instant::now();
    // Case 1: 0-byte RESET_STREAM on an unseen client bidi stream.
    let mut conn = connection();
    conn.on_reset(0, code::REQUEST_CANCELLED, now).unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::Reset {
            stream: 0,
            code: code::REQUEST_CANCELLED,
        }]
    );
    assert!(events(&mut conn).is_empty());

    // Case 2: partial HEADERS (not yet announced), then RESET_STREAM.
    let partial = headers(GET);
    conn.recv(4, &partial[..partial.len() - 1], false).unwrap();
    assert!(events(&mut conn).is_empty());
    conn.on_reset(4, code::REQUEST_CANCELLED, now).unwrap();
    assert_eq!(
        actions(&mut conn),
        [Action::Reset {
            stream: 4,
            code: code::REQUEST_CANCELLED,
        }]
    );
    assert!(events(&mut conn).is_empty());

    // Case 3: announced stream emits Event::Reset (handler owns Action::Reset via Command::Done).
    conn.recv(8, &post(None), false).unwrap();
    let _ = events(&mut conn);
    conn.on_reset(8, code::REQUEST_CANCELLED, now).unwrap();
    assert!(actions(&mut conn).is_empty());
    assert!(matches!(
        events(&mut conn).as_slice(),
        [Event::Reset {
            stream: 8,
            code: code::REQUEST_CANCELLED,
        }]
    ));

    // Case 4: flooding unseen bidi resets exhausts the cancel budget.
    let mut conn = connection();
    let mut err_at = None;
    for i in 0..(CANCEL_BURST as u64 + 1) {
        if let Err(e) = conn.on_reset(i * 4, code::REQUEST_CANCELLED, now) {
            err_at = Some((i, e.code));
            break;
        }
    }
    assert_eq!(err_at, Some((CANCEL_BURST as u64, code::EXCESSIVE_LOAD)));
}

#[test]
fn encode_response_lower_matches_reference_across_counts_and_varint_tiers() {
    let mut reference_section = Vec::new();
    let mut reference_frame = Vec::new();
    let mut out_lower = Vec::with_capacity(64 * 1024);
    let mut out_mixed = Vec::new();

    for count in [0usize, 1, 4, 8, 16, 64] {
        let lower_pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..count)
            .map(|i| {
                (
                    format!("x-header-{i:02}").into_bytes(),
                    format!("value-{i:02}-payload").into_bytes(),
                )
            })
            .collect();
        let mixed_pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..count)
            .map(|i| {
                (
                    format!("X-Header-{i:02}").into_bytes(),
                    format!("value-{i:02}-payload").into_bytes(),
                )
            })
            .collect();

        // Append after a non-empty prefix to verify `base > 0` in-place framing.
        out_lower.clear();
        out_lower.extend_from_slice(b"PRE");
        let ptr_before = out_lower.as_ptr();
        let cap_before = out_lower.capacity();
        encode_response_lower(
            200,
            lower_pairs
                .iter()
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .chain([(&b"connection"[..], &b"keep-alive"[..])]),
            &mut out_lower,
        );
        assert_eq!(
            out_lower.as_ptr(),
            ptr_before,
            "pre-sized buffer reallocated"
        );
        assert_eq!(out_lower.capacity(), cap_before);
        assert_eq!(&out_lower[..3], b"PRE");

        out_mixed.clear();
        encode_response(
            200,
            mixed_pairs
                .iter()
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .chain([
                    (&b"Connection"[..], &b"close"[..]),
                    (&b"Transfer-Encoding"[..], &b"chunked"[..]),
                ]),
            &mut out_mixed,
        );

        reference_section.clear();
        reference_frame.clear();
        qpack::encode(
            std::iter::once((&b":status"[..], &b"200"[..])).chain(
                lower_pairs
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            ),
            &mut reference_section,
        );
        frame::write_headers(&mut reference_frame, &reference_section);

        assert_eq!(&out_lower[3..], reference_frame.as_slice(), "count={count}");
        assert_eq!(out_mixed, reference_frame, "mixed count={count}");

        let mut reader = FrameReader::default();
        reader.push(&out_lower[3..]);
        let Some(Item::Frame {
            ty: kind::HEADERS,
            payload,
        }) = reader.next(1 << 20, H3Error::new(0, "")).unwrap()
        else {
            panic!("expected HEADERS frame");
        };
        let mut decoded = FieldList::default();
        qpack::decode(&payload, 1 << 20, &mut decoded).unwrap();
        let expected: Vec<(&[u8], &[u8])> = std::iter::once((&b":status"[..], &b"200"[..]))
            .chain(
                lower_pairs
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice())),
            )
            .collect();
        assert_eq!(decoded.iter().collect::<Vec<_>>(), expected);
    }

    // Exercise the 4-byte varint length branch (section_len >= 16_384).
    let huge_val = vec![b'z'; 20_000];
    out_lower.clear();
    encode_response_lower(200, [(&b"x-huge"[..], huge_val.as_slice())], &mut out_lower);
    reference_section.clear();
    reference_frame.clear();
    qpack::encode(
        [
            (&b":status"[..], &b"200"[..]),
            (&b"x-huge"[..], huge_val.as_slice()),
        ],
        &mut reference_section,
    );
    assert!(reference_section.len() >= 16_384);
    frame::write_headers(&mut reference_frame, &reference_section);
    assert_eq!(out_lower, reference_frame);
}

#[test]
fn encode_trailers_lower_matches_encode_trailers_and_drops_connection_fields() {
    let mut out_lower = Vec::with_capacity(4096);
    let ptr_before = out_lower.as_ptr();
    let cap_before = out_lower.capacity();

    encode_trailers_lower(
        [
            (&b"grpc-status"[..], &b"0"[..]),
            (&b"grpc-message"[..], &b"ok"[..]),
            (&b"connection"[..], &b"close"[..]),
            (&b"upgrade"[..], &b"h2c"[..]),
        ],
        &mut out_lower,
    );
    assert_eq!(out_lower.as_ptr(), ptr_before);
    assert_eq!(out_lower.capacity(), cap_before);

    let mut out_mixed = Vec::new();
    encode_trailers(
        [
            (&b"Grpc-Status"[..], &b"0"[..]),
            (&b"Grpc-Message"[..], &b"ok"[..]),
            (&b"Keep-Alive"[..], &b"timeout=5"[..]),
            (&b"Proxy-Connection"[..], &b"keep-alive"[..]),
        ],
        &mut out_mixed,
    );
    assert_eq!(out_lower, out_mixed);

    let mut reader = FrameReader::default();
    reader.push(&out_lower);
    let Some(Item::Frame {
        ty: kind::HEADERS,
        payload,
    }) = reader.next(4096, H3Error::new(0, "")).unwrap()
    else {
        panic!("expected trailing HEADERS");
    };
    let mut decoded = FieldList::default();
    qpack::decode(&payload, 4096, &mut decoded).unwrap();
    assert_eq!(
        decoded.iter().collect::<Vec<_>>(),
        [
            (&b"grpc-status"[..], &b"0"[..]),
            (&b"grpc-message"[..], &b"ok"[..]),
        ]
    );
}

#[test]
fn data_header_bytes_and_status_formatting_cover_all_tiers() {
    for (len, expected_hdr_len) in [
        (0usize, 2),
        (1, 2),
        (63, 2),
        (64, 3),
        (16_383, 3),
        (16_384, 5),
        (1_073_741_823, 5),
        (1_073_741_824, 9),
    ] {
        let mut stack = [0u8; 9];
        let hdr = data_header_bytes(len, &mut stack);
        assert_eq!(hdr.len(), expected_hdr_len, "len={len}");
        let mut ref_out = Vec::new();
        frame::write_header(&mut ref_out, kind::DATA, len);
        assert_eq!(hdr, ref_out.as_slice(), "len={len}");
    }

    for status in [
        0u16, 1, 99, 100, 200, 204, 304, 404, 431, 500, 999, 1000, 65535,
    ] {
        let mut buf = [0u8; 5];
        assert_eq!(
            format_status(status, &mut buf),
            status.to_string().as_bytes()
        );
    }
}

#[test]
fn incomplete_headers_drip_expires_at_deadline_and_spends_cancel_budget() {
    let mut conn = connection();
    let timeout = Duration::from_secs(10);
    let t0 = Instant::now();
    assert_eq!(conn.next_header_deadline(timeout), None);

    // Send 1 byte of a HEADERS frame on stream 0 at t0, then drip another byte
    // at t0 + 5s: the deadline must stay anchored at t0 + 10s.
    let full = headers(GET);
    conn.recv_at(0, &full[..1], false, t0).unwrap();
    assert_eq!(conn.next_header_deadline(timeout), Some(t0 + timeout));

    conn.recv_at(0, &full[1..2], false, t0 + Duration::from_secs(5))
        .unwrap();
    assert_eq!(
        conn.next_header_deadline(timeout),
        Some(t0 + timeout),
        "dripping partial HEADERS must not extend read_header deadline"
    );

    // A second stream completes its HEADERS immediately and clears its deadline.
    conn.recv_at(4, &full, true, t0 + Duration::from_secs(6))
        .unwrap();
    assert_eq!(conn.next_header_deadline(timeout), Some(t0 + timeout));

    // Before deadline: nothing expires.
    assert!(
        conn.expire_headers(t0 + Duration::from_secs(9), timeout)
            .unwrap()
            .is_empty()
    );

    // At deadline: stream 0 aborts with H3_REQUEST_INCOMPLETE and clears deadline.
    assert_eq!(conn.expire_headers(t0 + timeout, timeout).unwrap(), vec![0]);
    assert_eq!(conn.next_header_deadline(timeout), None);
    assert_eq!(
        actions(&mut conn),
        [Action::Abort {
            stream: 0,
            code: code::REQUEST_INCOMPLETE,
        }]
    );

    // Late bytes on the expired stream are ignored and must not re-arm deadline.
    conn.recv_at(0, &full[2..], false, t0 + Duration::from_secs(11))
        .unwrap();
    assert_eq!(conn.next_header_deadline(timeout), None);

    // Flooding expired incomplete-header streams exhausts the cancel budget.
    let mut flood = connection();
    for i in 0..=(CANCEL_BURST as u64) {
        flood.recv_at(i * 4, &full[..1], false, t0).unwrap();
    }
    let err = flood.expire_headers(t0 + timeout, timeout).unwrap_err();
    assert_eq!(err.code, code::EXCESSIVE_LOAD);
}

#[test]
fn empty_data_and_unknown_frame_floods_exhaust_junk_budget() {
    let t0 = Instant::now();

    // 1. Empty DATA frame flood on an active POST body stream.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let empty_data = data(b"");
    let mut err_at = None;
    for i in 0..=(JUNK_BURST as usize) {
        if let Err(e) = conn.recv_at(0, &empty_data, false, t0) {
            err_at = Some((i, e.code));
            break;
        }
    }
    assert_eq!(err_at, Some((JUNK_BURST as usize, code::EXCESSIVE_LOAD)));

    // 2. Unknown/reserved (GREASE) frame flood on a request stream.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let mut grease = Vec::new();
    frame::write_header(&mut grease, 0x21, 0);
    let mut err_at = None;
    for i in 0..=(JUNK_BURST as usize) {
        if let Err(e) = conn.recv_at(0, &grease, false, t0) {
            err_at = Some((i, e.code));
            break;
        }
    }
    assert_eq!(err_at, Some((JUNK_BURST as usize, code::EXCESSIVE_LOAD)));

    // 3. Unknown/reserved frame flood on the control stream.
    let mut conn = connection();
    let mut err_at = None;
    for i in 0..=(JUNK_BURST as usize) {
        if let Err(e) = conn.recv_at(2, &grease, false, t0) {
            err_at = Some((i, e.code));
            break;
        }
    }
    assert_eq!(err_at, Some((JUNK_BURST as usize, code::EXCESSIVE_LOAD)));

    // 4. Steady low rate below JUNK_RATE (100/s < 200/s) is tolerated.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    for i in 0..1500u64 {
        let at = t0 + Duration::from_millis(i * 10);
        conn.recv_at(0, &empty_data, false, at).unwrap();
    }
}

#[test]
fn encode_response_and_trailers_drop_te_http2_settings_and_trim_ows() {
    let decode_one = |bytes: &[u8]| -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut reader = FrameReader::default();
        reader.push(bytes);
        let Some(Item::Frame {
            ty: kind::HEADERS,
            payload,
        }) = reader.next(4096, H3Error::new(0, "")).unwrap()
        else {
            panic!("expected HEADERS frame");
        };
        let mut decoded = FieldList::default();
        qpack::decode(&payload, 4096, &mut decoded).unwrap();
        decoded
            .iter()
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect()
    };

    let mut out = Vec::new();
    encode_response(
        200,
        [
            (&b"X-Demo"[..], &b"  trimmed \t"[..]),
            (b"TE", b"trailers"),
            (b"HTTP2-Settings", b"AAMAAABkAAQCAAAAAAIAAAAA"),
            (b"Connection", b"keep-alive"),
        ],
        &mut out,
    );
    assert_eq!(
        decode_one(&out),
        vec![
            (b":status".to_vec(), b"200".to_vec()),
            (b"x-demo".to_vec(), b"trimmed".to_vec()),
        ]
    );

    out.clear();
    encode_response_lower(
        200,
        [
            (&b"x-demo"[..], &b"\t value "[..]),
            (b"te", b"trailers"),
            (b"http2-settings", b"AAAA"),
        ],
        &mut out,
    );
    assert_eq!(
        decode_one(&out),
        vec![
            (b":status".to_vec(), b"200".to_vec()),
            (b"x-demo".to_vec(), b"value".to_vec()),
        ]
    );

    out.clear();
    encode_trailers(
        [
            (&b"Grpc-Status"[..], &b" 0 "[..]),
            (b"TE", b"trailers"),
            (b"HTTP2-Settings", b"AAAA"),
        ],
        &mut out,
    );
    assert_eq!(
        decode_one(&out),
        vec![(b"grpc-status".to_vec(), b"0".to_vec())]
    );

    out.clear();
    encode_trailers_lower(
        [
            (&b"grpc-status"[..], &b"\t0\t"[..]),
            (b"te", b"trailers"),
            (b"http2-settings", b"AAAA"),
        ],
        &mut out,
    );
    assert_eq!(
        decode_one(&out),
        vec![(b"grpc-status".to_vec(), b"0".to_vec())]
    );
}

#[test]
fn one_byte_data_frame_burst_coalesces_within_recv_and_flood_trips_excessive_load() {
    let t0 = Instant::now();

    // 1. Multiple adjacent 1-byte DATA frames within the junk burst coalesce
    // into a single Event::Data per recv call with exact payload preservation.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let _ = events(&mut conn);
    let mut burst = Vec::with_capacity(500 * 3);
    for i in 0..500usize {
        burst.extend_from_slice(&[kind::DATA as u8, 1, (i % 251) as u8]);
    }
    conn.recv_at(0, &burst, true, t0).unwrap();
    let got = events(&mut conn);
    assert_eq!(got.len(), 2, "expected coalesced Event::Data + Event::End");
    match &got[0] {
        Event::Data { stream: 0, data } => {
            assert_eq!(data.len(), 500);
            for (i, &b) in data.iter().enumerate() {
                assert_eq!(b, (i % 251) as u8);
            }
        }
        other => panic!("expected coalesced Event::Data, got {other:?}"),
    }
    assert!(matches!(&got[1], Event::End { stream: 0, .. }));

    // 2. Thousands of 1-byte DATA frames in a single 64 KiB slice finish fast
    // without quadratic draining and trip H3_EXCESSIVE_LOAD once JUNK_BURST is spent.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let mut flood = Vec::with_capacity(21_000 * 3);
    for _ in 0..21_000 {
        flood.extend_from_slice(&[kind::DATA as u8, 1, b'a']);
    }
    let err = conn.recv_at(0, &flood, false, t0).unwrap_err();
    assert_eq!(err.code, code::EXCESSIVE_LOAD);

    // 3. Normal 64+ byte DATA frames do NOT consume junk budget even in large bursts.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let _ = events(&mut conn);
    let payload = vec![b'x'; 64];
    let frame = data(&payload);
    let mut bulk = Vec::with_capacity(2_000 * frame.len());
    for _ in 0..2_000 {
        bulk.extend_from_slice(&frame);
    }
    conn.recv_at(0, &bulk, true, t0).unwrap();
    let got = events(&mut conn);
    assert_eq!(got.len(), 2);
    match &got[0] {
        Event::Data { stream: 0, data } => assert_eq!(data.len(), 2_000 * 64),
        other => panic!("expected coalesced Event::Data, got {other:?}"),
    }
}

#[test]
fn sequential_small_posts_with_separate_fin_or_trailers_never_trip_excessive_load() {
    let t0 = Instant::now();

    // 1. 2,000 sequential small (10 B) POST streams whose DATA arrives before a
    // separate bare FIN must never spend junk tokens or hit H3_EXCESSIVE_LOAD.
    let mut conn = connection();
    let req_head = post(Some("10"));
    let body = data(b"0123456789");
    for i in 0..2_000u64 {
        let stream = i * 4;
        conn.recv_at(stream, &req_head, false, t0).unwrap();
        conn.recv_at(stream, &body, false, t0).unwrap();
        conn.recv_at(stream, &[], true, t0).unwrap();
        let got = events(&mut conn);
        assert_eq!(got.len(), 3, "stream {stream}: Request + Data + End");
        assert!(matches!(
            &got[1],
            Event::Data { stream: s, data } if *s == stream && data == b"0123456789"
        ));
        assert!(matches!(
            &got[2],
            Event::End { stream: s, trailers } if *s == stream && trailers.is_empty()
        ));
        conn.request_done(stream);
        conn.forget(stream);
    }

    // 2. 2,000 sequential small (10 B) POST streams split across two packets and
    // followed by trailing HEADERS also stay completely uncharged.
    let mut conn = connection();
    let req_head = post(None);
    let trailers = headers(&[("x-digest", "ok")]);
    for i in 0..2_000u64 {
        let stream = i * 4;
        conn.recv_at(stream, &req_head, false, t0).unwrap();
        conn.recv_at(stream, &body[..5], false, t0).unwrap();
        conn.recv_at(stream, &body[5..], false, t0).unwrap();
        conn.recv_at(stream, &trailers, true, t0).unwrap();
        let got = events(&mut conn);
        assert_eq!(got.len(), 4, "stream {stream}: Request + 2 Data + End");
        assert!(matches!(
            &got[3],
            Event::End { stream: s, trailers } if *s == stream && trailers == b"x-digest: ok\r\n"
        ));
        conn.request_done(stream);
        conn.forget(stream);
    }

    // 3. A 1 byte DATA frame flood on one stream still immediately trips
    // H3_EXCESSIVE_LOAD right after the initial free frame plus JUNK_BURST.
    let mut conn = connection();
    conn.recv_at(0, &post(None), false, t0).unwrap();
    let one_byte = data(b"a");
    let mut err_at = None;
    for i in 0..=(JUNK_BURST as usize + 4) {
        if let Err(e) = conn.recv_at(0, &one_byte, false, t0) {
            err_at = Some((i, e.code));
            break;
        }
    }
    assert_eq!(
        err_at,
        Some((JUNK_BURST as usize + 1, code::EXCESSIVE_LOAD))
    );
}
