//! The server connection driven by a minimal in-test client: every frame
//! is built by hand, so each test names the RFC 9113 rule it checks.

use super::*;
use crate::h1::Framing;

/// A hand-rolled client: frames in, frames out.
struct Client {
    encoder: Encoder,
    decoder: Decoder,
    conn: Connection,
    now: Instant,
}

#[derive(Debug)]
struct Frame {
    header: FrameHeader,
    payload: Vec<u8>,
}

impl Client {
    fn new() -> Client {
        Client::with(Config::default())
    }

    fn with(config: Config) -> Client {
        let mut client = Client {
            encoder: Encoder::new(),
            decoder: Decoder::new(4096),
            conn: Connection::new(config),
            now: Instant::now(),
        };
        let mut bytes = PREFACE.to_vec();
        frame::settings(&mut bytes, &[]);
        client.send(&bytes);
        client
    }

    fn send(&mut self, bytes: &[u8]) {
        let used = self.conn.recv(bytes, self.now);
        assert_eq!(used, bytes.len(), "whole frames are consumed");
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut bytes = Vec::new();
        frame::write_header(&mut bytes, payload.len(), kind, flags, stream);
        bytes.extend_from_slice(payload);
        self.send(&bytes);
    }

    fn block(&mut self, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut block = Vec::new();
        self.encoder.encode(
            fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
            &mut block,
        );
        block
    }

    fn request(&mut self, stream: u32, fields: &[(&str, &str)], end_stream: bool) {
        let block = self.block(fields);
        let flags = frame::END_HEADERS | if end_stream { frame::END_STREAM } else { 0 };
        self.frame(frame::HEADERS, flags, stream, &block);
    }

    fn get(&mut self, stream: u32) {
        self.request(stream, &get_fields("/"), true);
    }

    /// Frames the server wrote since the last call.
    fn output(&mut self) -> Vec<Frame> {
        let out = std::mem::take(self.conn.output());
        let mut frames = Vec::new();
        let mut rest = &out[..];
        while rest.len() >= HEADER_LEN {
            let header = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
            let end = HEADER_LEN + header.length as usize;
            frames.push(Frame {
                header,
                payload: rest[HEADER_LEN..end].to_vec(),
            });
            rest = &rest[end..];
        }
        assert!(rest.is_empty());
        frames
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.conn.poll_event()).collect()
    }

    fn fields(&mut self, payload: &[u8]) -> Vec<(String, String)> {
        let mut list = FieldList::default();
        self.decoder.decode(payload, 1 << 20, &mut list).unwrap();
        list.iter()
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into(),
                    String::from_utf8_lossy(v).into(),
                )
            })
            .collect()
    }
}

fn get_fields(path: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]
}

fn post_fields() -> Vec<(&'static str, &'static str)> {
    vec![
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/upload"),
    ]
}

fn goaway_code(frames: &[Frame]) -> Option<ErrorCode> {
    frames
        .iter()
        .find(|f| f.header.kind == frame::GOAWAY)
        .map(|f| ErrorCode::from_u32(u32::from_be_bytes(f.payload[4..8].try_into().unwrap())))
}

fn rst_code(frames: &[Frame], stream: u32) -> Option<ErrorCode> {
    frames
        .iter()
        .find(|f| f.header.kind == frame::RST_STREAM && f.header.stream == stream)
        .map(|f| ErrorCode::from_u32(u32::from_be_bytes(f.payload[..4].try_into().unwrap())))
}

fn stream_of(event: &Event) -> u32 {
    match event {
        Event::Request { stream, .. }
        | Event::Data { stream, .. }
        | Event::End { stream, .. }
        | Event::Reset { stream, .. }
        | Event::Drained { stream, .. } => *stream,
        Event::GoAway { .. } => 0,
    }
}

#[test]
fn preface_and_settings_exchange() {
    let mut conn = Connection::new(Config::default());
    // Section 3.4: our SETTINGS is the first frame.
    let first = FrameHeader::parse(conn.output()[..9].try_into().unwrap());
    assert_eq!(
        (first.kind, first.flags, first.stream),
        (frame::SETTINGS, 0, 0)
    );
    conn.output().clear();
    // The preface may arrive in pieces.
    assert_eq!(conn.recv(&PREFACE[..10], Instant::now()), 0);
    let mut rest = PREFACE.to_vec();
    frame::settings(&mut rest, &[(setting::MAX_FRAME_SIZE, 20_000)]);
    assert_eq!(conn.recv(&rest, Instant::now()), rest.len());
    let ack = FrameHeader::parse(conn.output()[..9].try_into().unwrap());
    assert_eq!(
        (ack.kind, ack.flags, ack.length),
        (frame::SETTINGS, frame::ACK, 0)
    );
}

#[test]
fn a_bad_preface_or_first_frame_is_a_protocol_error() {
    let mut conn = Connection::new(Config::default());
    conn.recv(b"GET / HTTP/1.1\r\n\r\n", Instant::now());
    assert!(conn.is_finished());
    let mut conn = Connection::new(Config::default());
    let mut bytes = PREFACE.to_vec();
    frame::ping(&mut bytes, [0; 8], false);
    conn.recv(&bytes, Instant::now());
    let mut client = Client::new();
    client.conn = conn;
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
}

#[test]
fn a_request_and_its_response() {
    let mut client = Client::new();
    client.output();
    client.request(1, &get_fields("/index.html"), true);
    let events = client.events();
    let Event::Request {
        stream: 1,
        request,
        end_stream: true,
    } = &events[0]
    else {
        panic!("{events:?}");
    };
    assert_eq!(request.head.target(), b"/index.html");
    assert_eq!(request.head.framing(), Framing::None);

    let fields: Vec<(&[u8], &[u8])> =
        vec![(b"Content-Type", b"text/plain"), (b"Connection", b"close")];
    assert!(client.conn.send_response(1, 200, fields.into_iter(), false));
    assert!(client.conn.queue_data(1, b"hello".to_vec()));
    assert!(client.conn.queue_end(1, std::iter::empty()));
    client.conn.flush();
    let frames = client.output();
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    let headers = client.fields(&frames[0].payload);
    assert_eq!(
        headers,
        [
            (":status".into(), "200".into()),
            ("content-type".into(), "text/plain".into())
        ],
        "connection-specific fields are dropped (section 8.2.2)"
    );
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert_eq!(frames[1].payload, b"hello");
    assert!(frames[1].header.has(frame::END_STREAM));
    assert!(matches!(
        client.events()[..],
        [Event::Drained {
            stream: 1,
            bytes: 5
        }]
    ));
    client.conn.app_done(1);
    assert_eq!(client.conn.active_streams(), 0);
}

#[test]
fn request_bodies_trailers_and_content_length() {
    let mut client = Client::new();
    let mut fields = post_fields();
    fields.push(("content-length", "6"));
    client.request(1, &fields, false);
    client.frame(frame::DATA, 0, 1, b"abc");
    client.frame(frame::DATA, frame::END_STREAM, 1, b"def");
    let events = client.events();
    assert!(matches!(&events[1], Event::Data { data, .. } if data == b"abc"));
    assert!(matches!(&events[3], Event::End { trailers, .. } if trailers.is_empty()));

    // Section 8.1.1: DATA that does not add up to content-length is malformed.
    client.request(3, &fields, false);
    client.frame(frame::DATA, frame::END_STREAM, 3, b"abc");
    assert_eq!(rst_code(&client.output(), 3), Some(ErrorCode::Protocol));

    // Trailers end the stream and carry no pseudo-headers.
    client.request(5, &post_fields(), false);
    let block = client.block(&[("x-checksum", "abc")]);
    client.frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        5,
        &block,
    );
    let events = client.events();
    assert!(
        events.iter().any(|e| matches!(e, Event::End { stream: 5, trailers } if trailers == b"x-checksum: abc\r\n")),
        "{events:?}"
    );
    client.request(7, &post_fields(), false);
    let block = client.block(&[("x-checksum", "abc")]);
    client.frame(frame::HEADERS, frame::END_HEADERS, 7, &block);
    assert_eq!(
        rst_code(&client.output(), 7),
        Some(ErrorCode::Protocol),
        "trailers without END_STREAM"
    );
}

#[test]
fn malformed_requests_reset_only_their_stream() {
    let mut client = Client::new();
    client.output();
    client.request(
        1,
        &[(":method", "GET"), (":scheme", "https"), (":path", "")],
        true,
    );
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::Protocol));
    client.get(3);
    assert!(
        client
            .events()
            .iter()
            .any(|e| matches!(e, Event::Request { stream: 3, .. }))
    );
}

#[test]
fn stream_identifier_rules() {
    // Section 5.1.1: even identifiers, and going backwards, are connection errors.
    let mut client = Client::new();
    client.get(2);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
    let mut client = Client::new();
    client.get(5);
    client.get(3);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
    // Section 5.1: DATA, RST_STREAM and WINDOW_UPDATE on an idle stream.
    for kind in [frame::DATA, frame::RST_STREAM, frame::WINDOW_UPDATE] {
        let mut client = Client::new();
        client.frame(kind, 0, 9, &[0, 0, 0, 1]);
        assert_eq!(
            goaway_code(&client.output()),
            Some(ErrorCode::Protocol),
            "type {kind}"
        );
    }
}

#[test]
fn frames_on_closed_streams() {
    let mut client = Client::new();
    let close = |client: &mut Client, id: u32| {
        client.get(id);
        client.events();
        client.conn.send_response(id, 204, std::iter::empty(), true);
        client.conn.app_done(id);
        client.output();
    };
    // Closed normally: further DATA or HEADERS are STREAM_CLOSED (section 5.1).
    close(&mut client, 1);
    client.frame(frame::DATA, 0, 1, b"late");
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::StreamClosed));
    // Having said so once, we drop what else arrives on it.
    client.frame(frame::DATA, 0, 1, b"later");
    assert!(client.output().is_empty());
    // Half-closed (remote): DATA is STREAM_CLOSED too.
    client.get(5);
    client.frame(frame::DATA, 0, 5, b"x");
    assert_eq!(rst_code(&client.output(), 5), Some(ErrorCode::StreamClosed));
    // CONTINUATION after a closed stream's HEADERS is still a connection error.
    client.frame(frame::CONTINUATION, frame::END_HEADERS, 5, &[0x82]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
    // HEADERS reopening a stream that finished normally ends the connection.
    let mut client = Client::new();
    close(&mut client, 3);
    client.get(3);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::StreamClosed));
}

#[test]
fn an_early_response_stops_the_request_body_without_error() {
    let mut client = Client::new();
    client.request(1, &post_fields(), false);
    client.events();
    client.conn.send_response(1, 413, std::iter::empty(), true);
    client.conn.app_done(1);
    // Section 8.1: RST_STREAM with NO_ERROR after the complete response.
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::NoError));
    // Body the client already sent is discarded quietly.
    client.frame(frame::DATA, 0, 1, &[0; 100]);
    assert!(client.output().is_empty());
    assert_eq!(client.conn.active_streams(), 0);
}

#[test]
fn field_blocks_span_continuation_frames_contiguously() {
    let mut client = Client::new();
    let block = client.block(&get_fields("/split"));
    let (a, b) = block.split_at(block.len() / 2);
    client.frame(frame::HEADERS, frame::END_STREAM, 1, a);
    client.frame(frame::CONTINUATION, frame::END_HEADERS, 1, b);
    assert!(matches!(
        client.events()[..],
        [Event::Request { stream: 1, .. }]
    ));

    // Section 4.3: anything else in between is a connection error.
    let mut client = Client::new();
    let block = client.block(&get_fields("/"));
    client.frame(frame::HEADERS, frame::END_STREAM, 1, &block[..2]);
    client.frame(frame::PRIORITY, 0, 3, &[0, 0, 0, 0, 16]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
    let mut client = Client::new();
    client.frame(frame::CONTINUATION, frame::END_HEADERS, 1, &[0x82]);
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::Protocol),
        "CONTINUATION alone"
    );
}

#[test]
fn huge_field_blocks_end_the_connection() {
    let mut client = Client::with(Config {
        max_field_block: 1000,
        ..Config::default()
    });
    client.frame(frame::HEADERS, 0, 1, &[0; 600]);
    client.frame(frame::CONTINUATION, 0, 1, &[0; 600]);
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
}

#[test]
fn oversized_header_lists_get_431_and_keep_hpack_in_step() {
    let mut client = Client::with(Config {
        max_header_list: 300,
        ..Config::default()
    });
    client.output();
    let long = "v".repeat(400);
    let mut fields = get_fields("/");
    fields.push(("x-long", &long));
    client.request(1, &fields, true);
    let frames = client.output();
    assert_eq!(
        client.fields(&frames[0].payload),
        [(":status".into(), "431".into())]
    );
    client.get(3);
    assert!(
        client
            .events()
            .iter()
            .any(|e| matches!(e, Event::Request { stream: 3, .. }))
    );
}

#[test]
fn a_broken_header_block_is_a_compression_error() {
    let mut client = Client::new();
    // An index far past both tables.
    client.frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
        &[0xff, 0x7f],
    );
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Compression));
}

#[test]
fn flow_control_limits_what_we_send() {
    let mut client = Client::new();
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 10]);
    client.get(1);
    client.events();
    client.output();
    client.conn.send_response(1, 200, std::iter::empty(), false);
    client.conn.queue_data(1, vec![b'x'; 25]);
    client.conn.queue_end(1, std::iter::empty());
    client.conn.flush();
    let frames = client.output();
    let sent: usize = frames
        .iter()
        .filter(|f| f.header.kind == frame::DATA)
        .map(|f| f.payload.len())
        .sum();
    assert_eq!(sent, 10, "the peer's initial window is 10");
    // A stream WINDOW_UPDATE lets more out; END_STREAM needs no window.
    client.frame(frame::WINDOW_UPDATE, 0, 1, &15u32.to_be_bytes());
    client.conn.flush();
    let frames = client.output();
    let data: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.header.kind == frame::DATA)
        .collect();
    assert_eq!(data.iter().map(|f| f.payload.len()).sum::<usize>(), 15);
    assert!(data.last().unwrap().header.has(frame::END_STREAM));
}

#[test]
fn window_overflow_and_zero_increments() {
    let mut client = Client::new();
    client.frame(frame::WINDOW_UPDATE, 0, 0, &0x7fff_ffffu32.to_be_bytes());
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::FlowControl));
    let mut client = Client::new();
    client.frame(frame::WINDOW_UPDATE, 0, 0, &0u32.to_be_bytes());
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
    let mut client = Client::new();
    client.request(1, &post_fields(), false);
    client.frame(frame::WINDOW_UPDATE, 0, 1, &0u32.to_be_bytes());
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::Protocol));
    client.request(3, &post_fields(), false);
    client.frame(frame::WINDOW_UPDATE, 0, 3, &0x7fff_ffffu32.to_be_bytes());
    assert_eq!(rst_code(&client.output(), 3), Some(ErrorCode::FlowControl));
    // Section 6.5.2: SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1.
    let mut client = Client::new();
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x80, 0, 0, 0]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::FlowControl));
}

#[test]
fn the_client_must_respect_our_receive_window() {
    let mut client = Client::with(Config {
        stream_window: 100,
        ..Config::default()
    });
    client.request(1, &post_fields(), false);
    client.frame(frame::DATA, 0, 1, &[0; 101]);
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::FlowControl));
}

#[test]
fn consumed_body_returns_window() {
    let mut client = Client::new();
    client.request(1, &post_fields(), false);
    client.output();
    let chunk = vec![0u8; 16 * 1024];
    for _ in 0..5 {
        client.frame(frame::DATA, 0, 1, &chunk);
    }
    assert!(
        client.output().is_empty(),
        "nothing returns before the handler reads"
    );
    client.conn.release(1, 5 * chunk.len());
    let frames = client.output();
    let updates: Vec<(u32, u32)> = frames
        .iter()
        .filter(|f| f.header.kind == frame::WINDOW_UPDATE)
        .map(|f| {
            (
                f.header.stream,
                u32::from_be_bytes(f.payload[..4].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        updates,
        [(1, 81_920)],
        "stream credit; the connection threshold is higher"
    );
}

#[test]
fn concurrency_counts_handlers_until_they_finish() {
    let mut client = Client::with(Config {
        max_concurrent_streams: 2,
        ..Config::default()
    });
    client.get(1);
    client.get(3);
    client.get(5);
    assert_eq!(
        rst_code(&client.output(), 5),
        Some(ErrorCode::RefusedStream)
    );
    // The client resets stream 1, but its handler still runs: still full.
    client.frame(frame::RST_STREAM, 0, 1, &8u32.to_be_bytes());
    client.get(7);
    assert_eq!(
        rst_code(&client.output(), 7),
        Some(ErrorCode::RefusedStream)
    );
    let events = client.events();
    assert!(events.iter().any(|e| matches!(
        e,
        Event::Reset {
            stream: 1,
            code: ErrorCode::Cancel
        }
    )));
    client.conn.app_done(1);
    client.get(9);
    assert!(
        client
            .events()
            .iter()
            .any(|e| matches!(e, Event::Request { stream: 9, .. }))
    );
}

#[test]
fn rapid_reset_is_cut_off() {
    let mut client = Client::new();
    let mut stream = 1;
    for _ in 0..1000 {
        client.get(stream);
        client.frame(frame::RST_STREAM, 0, stream, &8u32.to_be_bytes());
        for event in client.events() {
            if matches!(event, Event::Reset { .. }) {
                client.conn.app_done(stream_of(&event));
            }
        }
        stream += 2;
        if client.conn.is_finished() {
            break;
        }
    }
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
    assert!(stream < 1000, "stopped early, at stream {stream}");
}

#[test]
fn ping_flood_is_cut_off_but_pings_are_answered() {
    let mut client = Client::new();
    client.output();
    client.frame(frame::PING, 0, 0, b"12345678");
    let frames = client.output();
    assert_eq!(
        (frames[0].header.flags, &frames[0].payload[..]),
        (frame::ACK, &b"12345678"[..])
    );
    client.frame(frame::PING, frame::ACK, 0, b"12345678");
    assert!(client.output().is_empty(), "an ACK is never answered");
    for _ in 0..2000 {
        client.frame(frame::PING, 0, 0, b"flooding");
        if client.conn.is_finished() {
            break;
        }
    }
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
}

#[test]
fn frame_size_and_settings_rules() {
    let mut client = Client::new();
    client.frame(frame::DATA, 0, 1, &vec![0; 16_385]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::FrameSize));
    for (payload, flags, code) in [
        (vec![0, 5, 0, 0, 0, 1], 0, ErrorCode::Protocol),
        (vec![0, 2, 0, 0, 0, 2], 0, ErrorCode::Protocol),
        (vec![0, 1], 0, ErrorCode::FrameSize),
        (vec![], frame::ACK, ErrorCode::Protocol),
    ] {
        let mut client = Client::new();
        if payload.is_empty() {
            client.frame(frame::SETTINGS, flags, 3, &payload);
        } else {
            client.frame(frame::SETTINGS, flags, 0, &payload);
        }
        assert_eq!(goaway_code(&client.output()), Some(code), "{payload:?}");
    }
    let mut client = Client::new();
    client.frame(frame::SETTINGS, frame::ACK, 0, &[0; 6]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::FrameSize));
    let mut client = Client::new();
    client.frame(frame::SETTINGS, 0, 0, &[0x99, 0x99, 0, 0, 0, 1]);
    assert!(
        goaway_code(&client.output()).is_none(),
        "unknown settings are ignored"
    );
}

#[test]
fn priority_rules() {
    let mut client = Client::new();
    client.frame(frame::PRIORITY, 0, 1, &[0, 0, 0, 3, 16, 0]);
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::FrameSize));
    client.frame(frame::PRIORITY, 0, 3, &[0, 0, 0, 3, 16]);
    assert_eq!(
        rst_code(&client.output(), 3),
        Some(ErrorCode::Protocol),
        "depends on itself"
    );
    client.frame(frame::PRIORITY, 0, 0, &[0, 0, 0, 1, 16]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
}

#[test]
fn unknown_frames_are_ignored_and_push_promise_refused() {
    let mut client = Client::new();
    client.output();
    client.frame(0x42, 0xff, 0, b"extension");
    assert!(client.output().is_empty());
    client.frame(frame::PUSH_PROMISE, frame::END_HEADERS, 1, &[0, 0, 0, 2]);
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
}

#[test]
fn graceful_shutdown_takes_two_goaways() {
    let mut client = Client::new();
    client.get(1);
    client.events();
    client.output();
    client.conn.shutdown();
    let frames = client.output();
    let last = |f: &Frame| u32::from_be_bytes(f.payload[..4].try_into().unwrap());
    assert_eq!(last(&frames[0]), 0x7fff_ffff);
    let ping = frames
        .iter()
        .find(|f| f.header.kind == frame::PING)
        .unwrap();
    let marker = ping.payload.clone();
    // A stream opened before the client saw GOAWAY is still served.
    client.get(3);
    client.frame(frame::PING, frame::ACK, 0, &marker);
    let frames = client.output();
    assert_eq!(last(&frames[0]), 3);
    client.get(5);
    let events = client.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Request { stream: 3, .. }))
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Request { stream: 5, .. })),
        "after the last stream"
    );
    assert!(!client.conn.is_finished(), "streams 1 and 3 are running");
    for id in [1, 3] {
        client.conn.send_response(id, 204, std::iter::empty(), true);
        client.conn.app_done(id);
    }
    assert!(client.conn.is_finished());
}

#[test]
fn padding_counts_toward_flow_control_and_comes_back() {
    let mut client = Client::new();
    client.request(1, &post_fields(), false);
    let mut payload = vec![200u8];
    payload.extend_from_slice(b"hi");
    payload.extend_from_slice(&[0; 200]);
    client.frame(frame::DATA, frame::PADDED, 1, &payload);
    let events = client.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Data { data, .. } if data == b"hi"))
    );
    let mut bad = vec![5u8, 1, 2];
    bad.extend_from_slice(&[0; 2]);
    client.frame(frame::DATA, frame::PADDED, 1, &bad);
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::Protocol),
        "padding too long"
    );
}

#[test]
fn closed_unread_body_returns_connection_window_immediately() {
    let mut client = Client::with(Config {
        connection_window: 65_535,
        stream_window: 65_535,
        ..Config::default()
    });
    client.output();
    client.request(1, &post_fields(), false);
    client.frame(frame::DATA, 0, 1, &vec![b'a'; 16_384]);
    client.frame(frame::DATA, frame::END_STREAM, 1, &vec![b'a'; 16_384]);
    client.events();
    client.output();
    // Handler answers without ever calling release() on the body.
    client.conn.send_response(1, 403, std::iter::empty(), true);
    client.conn.app_done(1);
    let frames = client.output();
    assert!(
        frames
            .iter()
            .any(|f| f.header.kind == frame::WINDOW_UPDATE && f.header.stream == 0),
        "after_close must return unread body bytes to connection window"
    );
}

#[test]
fn zero_length_continuation_flood_is_stopped() {
    let mut client = Client::new();
    client.output();
    client.frame(frame::HEADERS, 0, 1, &[]);
    for _ in 0..40 {
        client.frame(frame::CONTINUATION, 0, 1, &[]);
    }
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
}

#[test]
fn post_goaway_streams_do_not_kill_active_ones_or_raise_last_stream_id() {
    let mut client = Client::new();
    client.get(1);
    client.events();
    client.output();
    client.conn.shutdown_now();
    client.output();
    // In-flight stream 3 with body and trailing HEADERS arrives after GOAWAY(1).
    client.request(3, &post_fields(), false);
    client.frame(frame::DATA, 0, 3, b"hello");
    let mut trailers = Vec::new();
    client
        .encoder
        .encode([(&b"x-t"[..], &b"1"[..])].into_iter(), &mut trailers);
    client.frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        3,
        &trailers,
    );
    assert!(
        goaway_code(&client.output()).is_none(),
        "post-GOAWAY stream must be ignored without aborting stream 1"
    );
    assert!(!client.conn.is_finished());
    client.conn.send_response(1, 200, std::iter::empty(), true);
    client.conn.app_done(1);
    assert!(client.conn.is_finished());
}

#[test]
fn even_stream_id_below_highest_is_protocol_error() {
    let mut client = Client::new();
    client.get(3);
    client.events();
    client.output();
    client.frame(frame::RST_STREAM, 0, 2, &0u32.to_be_bytes());
    assert_eq!(goaway_code(&client.output()), Some(ErrorCode::Protocol));
}

#[test]
fn initial_window_update_ignores_closed_streams_awaiting_app_done() {
    let mut client = Client::new();
    client.get(1);
    client.events();
    client.output();
    // Push stream 1's send window close to MAX_WINDOW, then close on the wire
    // while the handler has not yet called app_done(1).
    let inc = (crate::h2::MAX_WINDOW as u32) - 65_535;
    client.frame(frame::WINDOW_UPDATE, 0, 1, &inc.to_be_bytes());
    client.conn.send_response(1, 204, std::iter::empty(), true);
    client.output();
    // Increasing INITIAL_WINDOW_SIZE must not overflow the already-closed stream 1.
    let mut payload = Vec::new();
    payload.extend_from_slice(&setting::INITIAL_WINDOW_SIZE.to_be_bytes());
    payload.extend_from_slice(&131_072u32.to_be_bytes());
    client.frame(frame::SETTINGS, 0, 0, &payload);
    assert!(goaway_code(&client.output()).is_none());
}

#[test]
fn preface_and_continuation_header_deadlines_fail_closed() {
    let t0 = Instant::now();
    let timeout = Duration::from_secs(10);

    // Preface + SETTINGS tracking.
    let mut conn = Connection::new(Config::default());
    assert!(conn.is_awaiting_preface());
    assert!(!conn.has_incomplete_headers());
    assert_eq!(conn.next_header_deadline(timeout), None);
    conn.recv(&PREFACE[..10], t0);
    assert!(conn.is_awaiting_preface());
    conn.recv(PREFACE, t0);
    assert!(
        conn.is_awaiting_preface(),
        "still awaiting initial SETTINGS"
    );
    let mut settings = Vec::new();
    frame::settings(&mut settings, &[]);
    conn.recv(&settings, t0);
    assert!(!conn.is_awaiting_preface());

    // Open stream 1 normally, then start stream 3 HEADERS without END_HEADERS
    // at t0 and drip a CONTINUATION at t0 + 5s: deadline stays anchored at t0.
    let mut client = Client::new();
    client.now = t0;
    client.output();
    client.get(1);
    client.events();
    let block = client.block(&get_fields("/slow"));
    let split = block.len() / 2;
    client.frame(frame::HEADERS, 0, 3, &block[..split]);
    assert!(client.conn.has_incomplete_headers());
    assert_eq!(client.conn.header_started(), Some(t0));
    assert_eq!(
        client.conn.next_header_deadline(timeout),
        Some(t0 + timeout)
    );

    client.now = t0 + Duration::from_secs(5);
    client.frame(frame::CONTINUATION, 0, 3, &block[split..split + 1]);
    assert_eq!(
        client.conn.next_header_deadline(timeout),
        Some(t0 + timeout),
        "dripping CONTINUATION must not extend readHeader deadline"
    );
    assert!(
        !client
            .conn
            .expire_continuation(t0 + Duration::from_secs(9), timeout)
    );
    assert!(client.conn.has_incomplete_headers());

    // At deadline: connection closes with GOAWAY(ENHANCE_YOUR_CALM) even while
    // stream 1 is active.
    assert!(client.conn.expire_continuation(t0 + timeout, timeout));
    assert!(!client.conn.has_incomplete_headers());
    assert_eq!(client.conn.header_started(), None);
    assert_eq!(client.conn.next_header_deadline(timeout), None);
    assert_eq!(
        goaway_code(&client.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
    assert!(client.conn.is_finished());
    assert_eq!(
        client.conn.failure().map(|(c, _)| c),
        Some(ErrorCode::EnhanceYourCalm)
    );

    // Completing a CONTINUATION before timeout clears header_started cleanly.
    let mut ok_client = Client::new();
    ok_client.now = t0;
    let block = ok_client.block(&get_fields("/ok"));
    ok_client.frame(frame::HEADERS, 0, 1, &block[..1]);
    assert!(ok_client.conn.has_incomplete_headers());
    ok_client.now = t0 + Duration::from_secs(2);
    ok_client.frame(frame::CONTINUATION, frame::END_HEADERS, 1, &block[1..]);
    assert!(!ok_client.conn.has_incomplete_headers());
    assert_eq!(ok_client.conn.header_started(), None);
    assert!(
        !ok_client
            .conn
            .expire_continuation(t0 + Duration::from_secs(30), timeout)
    );

    // Driver-initiated fail_connection sends GOAWAY and finishes the connection.
    let mut aborted = Client::new();
    aborted.output();
    aborted.conn.fail_connection(ErrorCode::EnhanceYourCalm);
    assert_eq!(
        goaway_code(&aborted.output()),
        Some(ErrorCode::EnhanceYourCalm)
    );
    assert!(aborted.conn.is_finished());
}
