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

#[test]
fn send_preencoded_response_flushes_table_updates_interleaves_and_splits_continuation() {
    use crate::hpack::{encode_stateless_field, encode_stateless_status, http_date_hpack_field};

    let mut client = Client::new();
    client.output();

    // Build a reusable stateless pre-encoded 200 header block.
    let mut static_block = Vec::new();
    encode_stateless_status(200, &mut static_block);
    encode_stateless_field(b"content-type", b"text/plain", false, &mut static_block);
    encode_stateless_field(b"etag", b"\"v1\"", false, &mut static_block);
    encode_stateless_field(b"vary", b"Accept-Encoding", false, &mut static_block);

    let body: Arc<[u8]> = Arc::from(b"preencoded-shared-payload".to_vec());

    // Stream 1: stateful response that populates the dynamic table.
    client.get(1);
    assert!(matches!(
        client.events()[..],
        [Event::Request { stream: 1, .. }]
    ));
    assert!(
        client.conn.send_response(
            1,
            200,
            [
                (&b"content-type"[..], &b"application/json"[..]),
                (b"x-stateful", b"entry-one"),
            ]
            .into_iter(),
            true,
        )
    );
    client.conn.app_done(1);
    let frames = client.output();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        client.fields(&frames[0].payload),
        [
            (":status".into(), "200".into()),
            ("content-type".into(), "application/json".into()),
            ("x-stateful".into(), "entry-one".into()),
        ]
    );
    assert!(!client.decoder.table().is_empty());

    // Client changes SETTINGS_HEADER_TABLE_SIZE twice (0 then 512) before our
    // next response, which will be a pre-encoded stateless response!
    let mut settings_payload = Vec::new();
    settings_payload.extend_from_slice(&setting::HEADER_TABLE_SIZE.to_be_bytes());
    settings_payload.extend_from_slice(&0u32.to_be_bytes());
    settings_payload.extend_from_slice(&setting::HEADER_TABLE_SIZE.to_be_bytes());
    settings_payload.extend_from_slice(&512u32.to_be_bytes());
    client.frame(frame::SETTINGS, 0, 0, &settings_payload);
    client.output(); // discard SETTINGS ACK

    // Stream 3: pre-encoded response + shared body; must flush table size
    // updates (0 then 512) at byte 0 BEFORE `static_block`.
    client.get(3);
    assert!(matches!(
        client.events()[..],
        [Event::Request { stream: 3, .. }]
    ));
    let (date_buf, date_len) = http_date_hpack_field();
    assert!(client.conn.send_preencoded_response(
        3,
        &[&static_block, &date_buf[..date_len]],
        false,
    ));
    // Duplicate final response on same stream must be rejected.
    assert!(
        !client
            .conn
            .send_preencoded_response(3, &[&static_block], true)
    );
    assert!(client.conn.queue_data_shared(3, Arc::clone(&body), 0));
    assert!(client.conn.queue_end(3, std::iter::empty()));
    client.conn.flush();

    let frames = client.output();
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(!frames[0].header.has(frame::END_STREAM));
    assert!(frames[0].header.has(frame::END_HEADERS));
    assert_eq!(
        frames[0].payload[0], 0x20,
        "pending table size update (0) must appear at byte 0"
    );
    let decoded = client.fields(&frames[0].payload);
    assert_eq!(decoded.len(), 5);
    assert_eq!(decoded[0], (":status".into(), "200".into()));
    assert_eq!(decoded[1], ("content-type".into(), "text/plain".into()));
    assert_eq!(decoded[2], ("etag".into(), "\"v1\"".into()));
    assert_eq!(decoded[3], ("vary".into(), "Accept-Encoding".into()));
    assert_eq!(decoded[4].0, "date");
    assert_eq!(decoded[4].1.len(), 29);
    assert_eq!(client.decoder.table().max(), 512);
    assert!(
        client.decoder.table().is_empty(),
        "evicted by 0 then untouched by stateless"
    );
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert!(frames[1].header.has(frame::END_STREAM));
    assert_eq!(frames[1].payload, body.as_ref());
    client.conn.app_done(3);
    assert_eq!(client.conn.active_streams(), 0);
    // Closed stream must reject send_preencoded_response.
    assert!(
        !client
            .conn
            .send_preencoded_response(3, &[&static_block], true)
    );

    // Stream 5: stateful response again after pre-encoded + size update,
    // verifying encoder/decoder dynamic tables remain bit-exact.
    client.get(5);
    client.events();
    assert!(client.conn.send_response(
        5,
        200,
        [(&b"x-stateful"[..], &b"entry-two"[..])].into_iter(),
        true,
    ));
    client.conn.app_done(5);
    let frames = client.output();
    assert_eq!(
        client.fields(&frames[0].payload),
        [
            (":status".into(), "200".into()),
            ("x-stateful".into(), "entry-two".into()),
        ]
    );
    assert_eq!(client.decoder.table().len(), 1);
    assert_eq!(client.conn.active_streams(), 0);

    // Stream 7: pre-encoded header block larger than peer_max_frame (16,384)
    // WITH a pending table size update must emit HEADERS + CONTINUATION.
    let mut size_256 = Vec::new();
    size_256.extend_from_slice(&setting::HEADER_TABLE_SIZE.to_be_bytes());
    size_256.extend_from_slice(&256u32.to_be_bytes());
    client.frame(frame::SETTINGS, 0, 0, &size_256);
    client.output();

    client.get(7);
    client.events();
    let mut big_block = Vec::new();
    encode_stateless_status(200, &mut big_block);
    let pad_val = vec![b'a'; 4000];
    for i in 0..8 {
        let name = format!("x-big-{i}");
        encode_stateless_field(name.as_bytes(), &pad_val, false, &mut big_block);
    }
    assert!(big_block.len() > MIN_FRAME_SIZE as usize);
    assert!(client.conn.send_preencoded_response(7, &[&big_block], true));
    client.conn.app_done(7);

    let frames = client.output();
    assert!(frames.len() >= 2, "must split across CONTINUATION");
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(frames[0].header.has(frame::END_STREAM));
    assert!(!frames[0].header.has(frame::END_HEADERS));
    assert_eq!(frames.last().unwrap().header.kind, frame::CONTINUATION);
    assert!(frames.last().unwrap().header.has(frame::END_HEADERS));
    assert!(!frames.last().unwrap().header.has(frame::END_STREAM));
    let mut reassembled = Vec::new();
    for f in &frames {
        reassembled.extend_from_slice(&f.payload);
    }
    let decoded = client.fields(&reassembled);
    assert_eq!(decoded.len(), 9);
    assert_eq!(decoded[0], (":status".into(), "200".into()));
    assert_eq!(client.decoder.table().max(), 256);
    assert_eq!(client.conn.active_streams(), 0);
}

#[test]
fn inline_fast_path_get_head_flow_control_and_stream_accounting() {
    use crate::hpack::{encode_stateless_field, encode_stateless_status, http_date_hpack_field};

    let mut client = Client::with(Config {
        max_concurrent_streams: 2,
        ..Config::default()
    });
    client.output();

    let mut ok_headers = Vec::new();
    encode_stateless_status(200, &mut ok_headers);
    encode_stateless_field(b"content-type", b"text/html", false, &mut ok_headers);
    let body: Arc<[u8]> = Arc::from(b"hello fast h2".to_vec());

    // Helper to send a request frame via `recv_with_fast_path`.
    let send_fast =
        |client: &mut Client,
         stream: u32,
         fields: &[(&str, &str)],
         end_stream: bool,
         on_fast: &mut dyn FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>)| {
            let block = client.block(fields);
            let flags = frame::END_HEADERS | if end_stream { frame::END_STREAM } else { 0 };
            let mut bytes = Vec::new();
            frame::write_header(&mut bytes, block.len(), frame::HEADERS, flags, stream);
            bytes.extend_from_slice(&block);
            let used = client.conn.recv_with_fast_path(&bytes, client.now, on_fast);
            assert_eq!(used, bytes.len());
        };

    // 1. Fast-path GET (direct zero-alloc emission: active_streams stays 0).
    let mut saw_req = None;
    send_fast(
        &mut client,
        1,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/app.js"),
            ("host", "EXAMPLE.COM:443"),
            ("accept-encoding", "br, gzip"),
            ("te", "Trailers"),
            ("content-length", "0"),
        ],
        true,
        &mut |req, resp| {
            saw_req = Some((
                req.stream_id,
                req.method,
                req.path.to_vec(),
                req.authority.to_vec(),
                req.scheme.to_vec(),
                req.accept_encoding.map(|v| v.to_vec()),
            ));
            let (date_buf, date_len) = http_date_hpack_field();
            assert!(resp.send_preencoded(
                &[&ok_headers, &date_buf[..date_len]],
                Some(Arc::clone(&body)),
            ));
            // Second call on the same responder is ignored.
            assert!(!resp.send_preencoded(&[&ok_headers], None));
        },
    );
    assert_eq!(
        saw_req,
        Some((
            1,
            FastH2Method::Get,
            b"/app.js".to_vec(),
            b"example.com".to_vec(),
            b"https".to_vec(),
            Some(b"br, gzip".to_vec()),
        ))
    );
    assert!(
        client.events().is_empty(),
        "fast hit emits no Event::Request"
    );
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(!frames[0].header.has(frame::END_STREAM));
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert!(frames[1].header.has(frame::END_STREAM));
    assert_eq!(frames[1].payload, body.as_ref());
    let decoded = client.fields(&frames[0].payload);
    assert_eq!(decoded[0], (":status".into(), "200".into()));
    assert_eq!(decoded[1], ("content-type".into(), "text/html".into()));
    assert_eq!(decoded[2].0, "date");

    // 2. Fast-path HEAD (even if body is passed, HEAD sends END_STREAM on HEADERS and zero DATA).
    send_fast(
        &mut client,
        3,
        &[
            (":method", "HEAD"),
            (":scheme", "http"),
            (":path", "/index.html"),
            ("host", "only-host.test"),
        ],
        true,
        &mut |req, resp| {
            assert_eq!(req.method, FastH2Method::Head);
            assert_eq!(req.authority, b"only-host.test");
            assert_eq!(req.scheme, b"http");
            assert_eq!(req.accept_encoding, None);
            assert!(resp.send_preencoded(&[&ok_headers], Some(Arc::clone(&body))));
        },
    );
    assert!(client.events().is_empty());
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 1, "HEAD must emit zero DATA frames");
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(frames[0].header.has(frame::END_STREAM));
    assert!(frames[0].header.has(frame::END_HEADERS));

    // 3. Fast-path GET across HEADERS + CONTINUATION frames.
    let split_block = client.block(&get_fields("/via-continuation"));
    let mid = split_block.len() / 2;
    let mut cont_wire = Vec::new();
    frame::write_header(&mut cont_wire, mid, frame::HEADERS, frame::END_STREAM, 5);
    cont_wire.extend_from_slice(&split_block[..mid]);
    frame::write_header(
        &mut cont_wire,
        split_block.len() - mid,
        frame::CONTINUATION,
        frame::END_HEADERS,
        5,
    );
    cont_wire.extend_from_slice(&split_block[mid..]);
    let mut cont_hit = false;
    assert_eq!(
        client
            .conn
            .recv_with_fast_path(&cont_wire, client.now, |req, resp| {
                assert_eq!(req.path, b"/via-continuation");
                cont_hit = resp.send_preencoded(&[&ok_headers], None);
            }),
        cont_wire.len()
    );
    assert!(cont_hit);
    assert!(client.events().is_empty());
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].header.has(frame::END_STREAM));

    // 4. Repeated fast-path requests far exceeding max_concurrent_streams=2 never
    // leak stream slots or trigger REFUSED_STREAM.
    for i in 0..20u32 {
        let stream_id = 7 + i * 2;
        send_fast(
            &mut client,
            stream_id,
            &get_fields("/burst"),
            true,
            &mut |_req, resp| {
                resp.send_preencoded(&[&ok_headers], Some(Arc::clone(&body)));
            },
        );
        assert_eq!(client.conn.active_streams(), 0);
        client.output();
    }

    // 5. Flow-controlled fast-path GET: body > peer initial window queues with
    // app_done=true, resumes on WINDOW_UPDATE, and auto-reclaims to 0 streams.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 10]); // initial window = 10
    client.output();
    let big_body: Arc<[u8]> = Arc::from(vec![b'x'; 25]);
    send_fast(
        &mut client,
        47,
        &get_fields("/flow"),
        true,
        &mut |_req, resp| {
            resp.send_preencoded(&[&ok_headers], Some(Arc::clone(&big_body)));
        },
    );
    assert!(client.events().is_empty());
    assert_eq!(client.conn.active_streams(), 1);
    assert!(client.conn.has_pending_output());
    client.conn.flush();
    let frames = client.output();
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert_eq!(frames[1].payload.len(), 10);
    assert!(!frames[1].header.has(frame::END_STREAM));
    assert_eq!(client.conn.active_streams(), 1);
    // Grant remaining window; stream completes and removes itself automatically!
    client.frame(frame::WINDOW_UPDATE, 0, 47, &15u32.to_be_bytes());
    client.conn.flush();
    let frames = client.output();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header.kind, frame::DATA);
    assert_eq!(frames[0].payload.len(), 15);
    assert!(frames[0].header.has(frame::END_STREAM));
    assert_eq!(client.conn.active_streams(), 0);
    assert!(!client.conn.has_pending_output());

    // 6. Mid-body RST_STREAM on a flow-controlled fast-path stream reclaims slot
    // immediately without emitting a spurious Event::Reset.
    send_fast(
        &mut client,
        49,
        &get_fields("/reset-mid"),
        true,
        &mut |_req, resp| {
            resp.send_preencoded(&[&ok_headers], Some(Arc::clone(&big_body)));
        },
    );
    assert_eq!(client.conn.active_streams(), 1);
    client.events();
    client.output();
    client.frame(frame::RST_STREAM, 0, 49, &8u32.to_be_bytes());
    assert_eq!(client.conn.active_streams(), 0);
    assert!(
        client.events().is_empty(),
        "app_done=true fast stream must not emit Event::Reset"
    );

    // 7. Callback miss falls through seamlessly to Event::Request.
    let mut called = false;
    send_fast(
        &mut client,
        51,
        &get_fields("/miss"),
        true,
        &mut |req, _resp| {
            called = true;
            assert_eq!(req.path, b"/miss");
        },
    );
    assert!(called);
    assert_eq!(client.conn.active_streams(), 1);
    let events = client.events();
    assert!(matches!(
        &events[..],
        [Event::Request {
            stream: 51,
            end_stream: true,
            request,
        }] if request.head.target() == b"/miss"
    ));
    assert!(client.conn.send_response(51, 404, std::iter::empty(), true));
    client.conn.app_done(51);
    assert_eq!(client.conn.active_streams(), 0);
    let frames51 = client.output();
    assert_eq!(
        client.fields(&frames51[0].payload),
        [(":status".into(), "404".into())]
    );

    // 8. SETTINGS_HEADER_TABLE_SIZE update immediately preceding an inline
    // fast-path request (in the same `recv_with_fast_path` call) must flush
    // the dynamic table size update at byte 0 of the fast-path HEADERS block.
    // First populate the dynamic table with a stateful response on stream 53.
    client.get(53);
    client.events();
    assert!(client.conn.send_response(
        53,
        200,
        [(&b"x-dyn-before"[..], &b"cached-val"[..])].into_iter(),
        true,
    ));
    client.conn.app_done(53);
    let frames = client.output();
    let _ = client.fields(&frames[0].payload);
    assert!(!client.decoder.table().is_empty());

    let mut combined = Vec::new();
    frame::settings(&mut combined, &[(setting::HEADER_TABLE_SIZE, 128)]);
    let req55 = client.block(&get_fields("/after-table-resize"));
    frame::write_header(
        &mut combined,
        req55.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        55,
    );
    combined.extend_from_slice(&req55);
    let mut hit55 = false;
    assert_eq!(
        client
            .conn
            .recv_with_fast_path(&combined, client.now, |req, resp| {
                assert_eq!(req.stream_id, 55);
                hit55 = resp.send_preencoded(&[&ok_headers], None);
            }),
        combined.len()
    );
    assert!(hit55);
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    // frames[0] = SETTINGS ACK, frames[1] = fast-path HEADERS with size update at byte 0
    assert_eq!(frames[0].header.kind, frame::SETTINGS);
    assert!(frames[0].header.has(frame::ACK));
    assert_eq!(frames[1].header.kind, frame::HEADERS);
    assert_eq!(frames[1].payload[0] & 0xe0, 0x20, "size update at byte 0");
    let decoded55 = client.fields(&frames[1].payload);
    assert_eq!(
        decoded55,
        [
            (":status".into(), "200".into()),
            ("content-type".into(), "text/html".into()),
        ]
    );
    assert_eq!(client.decoder.table().max(), 128);

    // 9. When MAX_CONCURRENT_STREAMS (2) is full with active streams, a new
    // fast-path request must be refused with REFUSED_STREAM and NEVER invoke
    // the fast-path callback.
    client.get(57);
    client.get(59);
    client.events();
    client.output();
    assert_eq!(client.conn.active_streams(), 2);
    let mut refused_invoked = false;
    send_fast(
        &mut client,
        61,
        &get_fields("/over-limit"),
        true,
        &mut |_, _| refused_invoked = true,
    );
    assert!(!refused_invoked);
    assert_eq!(
        rst_code(&client.output(), 61),
        Some(ErrorCode::RefusedStream)
    );
    for id in [57, 59] {
        assert!(client.conn.send_response(id, 204, std::iter::empty(), true));
        client.conn.app_done(id);
    }
    assert_eq!(client.conn.active_streams(), 0);

    // 10. Closed fast-path stream enforces RFC 9113 closed-stream rules.
    client.output();
    client.frame(frame::DATA, 0, 1, b"late");
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::StreamClosed));
}

#[test]
fn inline_fast_path_rejects_all_malformed_and_bypasses_ineligible_requests() {
    let mut client = Client::new();
    client.output();

    // Every RFC 9113 §8.2/§8.3 malformed case must NEVER invoke the fast-path
    // callback and must fall through to `to_http1` -> RST_STREAM(Protocol).
    let mut many_headers = vec![
        (":method".to_string(), "GET".to_string()),
        (":scheme".to_string(), "https".to_string()),
        (":authority".to_string(), "example.com".to_string()),
        (":path".to_string(), "/many".to_string()),
    ];
    for i in 0..130 {
        many_headers.push((format!("x-h-{i}"), "1".to_string()));
    }
    let long_path = format!("/{}", "p".repeat(8 * 1024 + 1));

    let malformed_cases: Vec<(&str, Vec<(String, String)>)> = vec![
        (
            "uppercase name",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("Accept", "*/*"),
            ],
        ),
        (
            "connection header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("connection", "keep-alive"),
            ],
        ),
        (
            "keep-alive header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("keep-alive", "timeout=5"),
            ],
        ),
        (
            "proxy-connection header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("proxy-connection", "keep-alive"),
            ],
        ),
        (
            "transfer-encoding header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("transfer-encoding", "chunked"),
            ],
        ),
        (
            "upgrade header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("upgrade", "h2c"),
            ],
        ),
        (
            "te other than trailers",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("te", "gzip"),
            ],
        ),
        (
            ":protocol on GET",
            vec![
                (":method", "GET"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
            ],
        ),
        (
            "unknown pseudo-header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                (":status", "200"),
            ],
        ),
        (
            "pseudo-header after regular header",
            vec![
                (":method", "GET"),
                ("accept", "*/*"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
            ],
        ),
        (
            "duplicate :method",
            vec![
                (":method", "GET"),
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
            ],
        ),
        (
            "duplicate :path",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/a"),
                (":path", "/b"),
            ],
        ),
        (
            "host != :authority",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("host", "evil.com"),
            ],
        ),
        (
            "host port mismatch",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com:8443"),
                (":path", "/"),
                ("host", "example.com"),
            ],
        ),
        (
            "missing :authority and host",
            vec![(":method", "GET"), (":scheme", "https"), (":path", "/")],
        ),
        (
            "invalid host without :authority",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", "bad host"),
            ],
        ),
        (
            "end_stream + content-length: 5",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("content-length", "5"),
            ],
        ),
        (
            "leading space in value",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("x-test", " leading"),
            ],
        ),
        (
            "control byte in value",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("x-test", "a\x0bb"),
            ],
        ),
        (
            "empty :path",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", ""),
            ],
        ),
        (
            "absolute-form :path",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "https://evil.com/"),
            ],
        ),
        (
            "unsupported expect header",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("expect", "something-unknown"),
            ],
        ),
    ]
    .into_iter()
    .map(|(label, list)| {
        (
            label,
            list.into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    })
    .chain([
        ("too many headers (> 128)", many_headers),
        (
            "oversized :path (> 8 KiB)",
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "example.com".into()),
                (":path".into(), long_path),
            ],
        ),
    ])
    .collect();

    let mut next_stream = 1u32;
    for (label, fields) in malformed_cases {
        let mut block = Vec::new();
        // Encode directly without lowercasing so uppercase names reach the server!
        for (name, value) in &fields {
            crate::hpack::encode_int(&mut block, 0x00, 4, 0);
            crate::hpack::encode_str(&mut block, 0, 7, name.as_bytes());
            crate::hpack::encode_str(&mut block, 0, 7, value.as_bytes());
        }
        let mut wire = Vec::new();
        frame::write_header(
            &mut wire,
            block.len(),
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            next_stream,
        );
        wire.extend_from_slice(&block);
        let mut invoked = false;
        let used = client
            .conn
            .recv_with_fast_path(&wire, client.now, |_, _| invoked = true);
        assert_eq!(used, wire.len(), "case {label}");
        assert!(
            !invoked,
            "malformed case '{label}' must NEVER invoke fast callback"
        );
        assert_eq!(
            rst_code(&client.output(), next_stream),
            Some(ErrorCode::Protocol),
            "malformed case '{label}' must emit RST_STREAM(Protocol)"
        );
        assert!(client.events().is_empty(), "case {label}");
        next_stream += 2;
    }

    // Valid requests that MUST bypass the fast path (callback NOT invoked) and
    // arrive cleanly as Event::Request on the slow path:
    type BypassCase = (&'static str, bool, Vec<(&'static str, &'static str)>);
    let bypass_cases: Vec<BypassCase> = vec![
        ("GET without END_STREAM", false, get_fields("/open")),
        ("POST request", true, post_fields()),
        (
            "if-match",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("if-match", "\"a\""),
            ],
        ),
        (
            "if-none-match",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("if-none-match", "\"a\""),
            ],
        ),
        (
            "if-modified-since",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("if-modified-since", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ],
        ),
        (
            "if-unmodified-since",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("if-unmodified-since", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ],
        ),
        (
            "range",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("range", "bytes=0-99"),
            ],
        ),
        (
            "if-range",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("if-range", "\"a\""),
            ],
        ),
        (
            "repeated accept-encoding",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("accept-encoding", "br"),
                ("accept-encoding", "gzip"),
            ],
        ),
        (
            "expect 100-continue",
            true,
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("expect", "100-continue"),
            ],
        ),
    ];

    for (label, end_stream, fields) in bypass_cases {
        let block = client.block(&fields);
        let flags = frame::END_HEADERS | if end_stream { frame::END_STREAM } else { 0 };
        let mut wire = Vec::new();
        frame::write_header(&mut wire, block.len(), frame::HEADERS, flags, next_stream);
        wire.extend_from_slice(&block);
        let mut invoked = false;
        let used = client
            .conn
            .recv_with_fast_path(&wire, client.now, |_, _| invoked = true);
        assert_eq!(used, wire.len(), "bypass {label}");
        assert!(
            !invoked,
            "bypass case '{label}' must skip fast callback and fall back to slow path"
        );
        let events = client.events();
        assert!(
            matches!(
                events.as_slice(),
                [Event::Request { stream, end_stream: es, .. }]
                    if *stream == next_stream && *es == end_stream
            ),
            "bypass case '{label}' must emit Event::Request: {events:?}"
        );
        assert!(
            client
                .conn
                .send_response(next_stream, 200, std::iter::empty(), true)
        );
        client.conn.app_done(next_stream);
        client.output();
        next_stream += 2;
    }
    assert_eq!(client.conn.active_streams(), 0);
}

#[test]
fn fast_h2_query_splitting_and_zero_arc_inline_responder() {
    use crate::hpack::encode_stateless_response_block;

    let mut client = Client::new();
    client.output();

    let send_fast =
        |client: &mut Client,
         stream: u32,
         fields: &[(&str, &str)],
         on_fast: &mut dyn FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>)| {
            let block = client.block(fields);
            let flags = frame::END_HEADERS | frame::END_STREAM;
            let mut bytes = Vec::new();
            frame::write_header(&mut bytes, block.len(), frame::HEADERS, flags, stream);
            bytes.extend_from_slice(&block);
            let used = client.conn.recv_with_fast_path(&bytes, client.now, on_fast);
            assert_eq!(used, bytes.len());
        };

    let mut hdr_buf = Vec::with_capacity(256);

    // 1. Canonical query GET answered zero-Arc inline via FastH2Responder::send_preencoded_inline.
    let body = br#"{"sum":55}"#;
    let mut direct_bytes = 0usize;
    let mut saw_parts = None;
    send_fast(
        &mut client,
        1,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.test"),
            (":path", "/add?a=13&b=42"),
        ],
        &mut |req, resp| {
            saw_parts = Some((
                req.raw_target.to_vec(),
                req.path.to_vec(),
                req.query.to_vec(),
                req.has_query(),
                req.is_head(),
            ));
            hdr_buf.clear();
            encode_stateless_response_block(
                200,
                Some(b"application/json"),
                Some(body.len()),
                std::iter::empty(),
                &mut hdr_buf,
            );
            assert!(resp.send_preencoded_inline(&[&hdr_buf], body));
            assert!(!resp.send_preencoded_inline(&[&hdr_buf], body));
            direct_bytes = resp.direct_data_bytes();
        },
    );
    assert_eq!(
        saw_parts,
        Some((
            b"/add?a=13&b=42".to_vec(),
            b"/add".to_vec(),
            b"a=13&b=42".to_vec(),
            true,
            false,
        ))
    );
    assert_eq!(direct_bytes, body.len());
    assert!(client.events().is_empty());
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(!frames[0].header.has(frame::END_STREAM));
    let decoded = client.fields(&frames[0].payload);
    assert_eq!(decoded[0], (":status".into(), "200".into()));
    assert_eq!(
        decoded[1],
        ("content-type".into(), "application/json".into())
    );
    assert_eq!(decoded[2], ("content-length".into(), "10".into()));
    assert_eq!(decoded[3].0, "date");
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert!(frames[1].header.has(frame::END_STREAM));
    assert_eq!(frames[1].payload, body);

    // 2. HEAD with empty trailing `?` suppresses body and emits END_STREAM on HEADERS.
    let mut head_direct = 999usize;
    send_fast(
        &mut client,
        3,
        &[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "api.test"),
            (":path", "/json?"),
        ],
        &mut |req, resp| {
            assert_eq!(req.raw_target, b"/json?");
            assert_eq!(req.path, b"/json");
            assert_eq!(req.query, b"");
            assert!(req.has_query());
            assert!(req.is_head());
            assert!(resp.send_preencoded_inline(&[&hdr_buf], body));
            head_direct = resp.direct_data_bytes();
        },
    );
    assert_eq!(head_direct, 0);
    assert!(client.events().is_empty());
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(frames[0].header.has(frame::END_STREAM));

    // 3. Multi-frame body (> 16,384 bytes) via FastH2Responder::send_preencoded_inline.
    let multi_body: Vec<u8> = (0..40_000usize).map(|i| ((i * 7) % 251) as u8).collect();
    hdr_buf.clear();
    encode_stateless_response_block(
        200,
        Some(b"application/octet-stream"),
        Some(multi_body.len()),
        std::iter::empty(),
        &mut hdr_buf,
    );
    let mut multi_direct = 0usize;
    send_fast(
        &mut client,
        5,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.test"),
            (":path", "/blob?n=40000"),
        ],
        &mut |_req, resp| {
            assert!(resp.send_preencoded_inline(&[&hdr_buf], &multi_body));
            multi_direct = resp.direct_data_bytes();
        },
    );
    assert_eq!(multi_direct, multi_body.len());
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(
        frames.len(),
        4,
        "1 HEADERS + 3 DATA frames for 40,000 bytes"
    );
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert_eq!(frames[1].payload.len(), 16_384);
    assert!(!frames[1].header.has(frame::END_STREAM));
    assert_eq!(frames[2].payload.len(), 16_384);
    assert!(!frames[2].header.has(frame::END_STREAM));
    assert_eq!(frames[3].payload.len(), 40_000 - 32_768);
    assert!(frames[3].header.has(frame::END_STREAM));
    let mut got_body = Vec::new();
    for f in &frames[1..] {
        got_body.extend_from_slice(&f.payload);
    }
    assert_eq!(got_body, multi_body);

    // 4. Tight flow-control window declines inline send cleanly and falls back to Event::Request.
    // Remaining connection send_window = 65_535 - 10 - 40_000 = 25_525; 30_000 must decline.
    let too_big = vec![b'y'; 30_000];
    let mut declined = false;
    send_fast(
        &mut client,
        7,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.test"),
            (":path", "/tight?size=30000"),
        ],
        &mut |_req, resp| {
            assert!(!resp.send_preencoded_inline(&[&hdr_buf], &too_big));
            assert!(!resp.is_handled());
            declined = true;
        },
    );
    assert!(declined);
    assert!(
        client.output().is_empty(),
        "declined inline send writes zero bytes"
    );
    assert!(matches!(
        client.events().as_slice(),
        [Event::Request {
            stream: 7,
            end_stream: true,
            ..
        }]
    ));
    assert!(client.conn.send_response(7, 200, std::iter::empty(), true));
    client.conn.app_done(7);
    client.output();

    // 5. Non-canonical paths/queries bypass fast path cleanly to Event::Request.
    for (sid, target) in [(9u32, "/a//b"), (11, "/add?a=%20"), (13, "/a/b?x=[1]")] {
        let mut invoked = false;
        send_fast(
            &mut client,
            sid,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.test"),
                (":path", target),
            ],
            &mut |_, _| invoked = true,
        );
        assert!(
            !invoked,
            "non-canonical target {target} must bypass fast hook"
        );
        assert!(matches!(
            client.events().as_slice(),
            [Event::Request { stream, .. }] if *stream == sid
        ));
        assert!(
            client
                .conn
                .send_response(sid, 200, std::iter::empty(), true)
        );
        client.conn.app_done(sid);
        client.output();
    }
    assert_eq!(client.conn.active_streams(), 0);
}

#[test]
fn connection_send_preencoded_inline_covers_bodies_windows_backpressure_and_rfc_state() {
    use crate::hpack::{encode_stateless_field, encode_stateless_status};

    let mut client = Client::new();
    client.output();

    let mut hdr = Vec::new();
    encode_stateless_status(200, &mut hdr);
    encode_stateless_field(b"content-type", b"application/json", false, &mut hdr);

    // 1. Small body: writes HEADERS + DATA(END_STREAM), deducts both windows,
    // closes cleanly on app_done, and rejects duplicate sends.
    client.get(1);
    client.events();
    let payload = br#"{"ok":true}"#;
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(1, &[&hdr], payload, false),
        Ok(Some(payload.len()))
    );
    // Already closed for sending -> StreamClosed.
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(1, &[&hdr], payload, false),
        Err(ErrorCode::StreamClosed)
    );
    client.conn.app_done(1);
    assert_eq!(client.conn.active_streams(), 0);
    let frames = client.output();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert!(!frames[0].header.has(frame::END_STREAM));
    assert_eq!(
        client.fields(&frames[0].payload),
        [
            (":status".into(), "200".into()),
            ("content-type".into(), "application/json".into()),
        ]
    );
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert!(frames[1].header.has(frame::END_STREAM));
    assert_eq!(frames[1].payload, payload);
    // Closed stream enforces RFC 9113 closed-stream rules on late DATA.
    client.frame(frame::DATA, 0, 1, b"late");
    assert_eq!(rst_code(&client.output(), 1), Some(ErrorCode::StreamClosed));

    // 2. Already-responded open stream returns Err(ErrorCode::Protocol).
    client.get(3);
    client.events();
    assert!(client.conn.send_preencoded_response(3, &[&hdr], false));
    assert_eq!(
        client.conn.send_preencoded_inline(3, &[&hdr], b"x", false),
        Err(ErrorCode::Protocol)
    );
    assert!(client.conn.queue_end(3, std::iter::empty()));
    client.conn.flush();
    client.conn.app_done(3);
    client.output();

    // 3. Unknown / reset stream returns Err(ErrorCode::StreamClosed).
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(999, &[&hdr], b"x", false),
        Err(ErrorCode::StreamClosed)
    );

    // 4. Empty body and HEAD succeed even with 0 peer stream window and
    // preserve pending HPACK dynamic table size updates at byte 0.
    // Populate dynamic table first so table resize actually shrinks it.
    client.get(5);
    client.events();
    assert!(client.conn.send_response(
        5,
        200,
        [(&b"x-dyn"[..], &b"populated"[..])].into_iter(),
        true,
    ));
    client.conn.app_done(5);
    let f5 = client.output();
    let _ = client.fields(&f5[0].payload);

    let mut settings_zero = Vec::new();
    settings_zero.extend_from_slice(&setting::INITIAL_WINDOW_SIZE.to_be_bytes());
    settings_zero.extend_from_slice(&0u32.to_be_bytes());
    settings_zero.extend_from_slice(&setting::HEADER_TABLE_SIZE.to_be_bytes());
    settings_zero.extend_from_slice(&256u32.to_be_bytes());
    client.frame(frame::SETTINGS, 0, 0, &settings_zero);
    client.output(); // SETTINGS ACK

    // Stream 7: non-empty GET cannot fit in 0 stream window -> Ok(None), and
    // MUST NOT flush or lose the pending table size update!
    client.get(7);
    client.events();
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(7, &[&hdr], b"abc", false),
        Ok(None)
    );
    assert!(client.output().is_empty(), "Ok(None) must emit zero bytes");
    // Stream 7 is untouched, so empty body (or HEAD) succeeds and flushes table update at byte 0!
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(7, &[&hdr], b"ignored-on-head", true),
        Ok(Some(0))
    );
    client.conn.app_done(7);
    let f7 = client.output();
    assert_eq!(f7.len(), 1);
    assert_eq!(f7[0].header.kind, frame::HEADERS);
    assert!(f7[0].header.has(frame::END_STREAM));
    assert_eq!(
        f7[0].payload[0] & 0xe0,
        0x20,
        "table size update preserved and flushed"
    );
    let dec7 = client.fields(&f7[0].payload);
    assert_eq!(dec7[0], (":status".into(), "200".into()));
    assert_eq!(client.decoder.table().max(), 256);

    // Stream 9: empty GET with 0 stream window -> Ok(Some(0)), HEADERS(END_STREAM).
    client.get(9);
    client.events();
    assert_eq!(
        client.conn.send_preencoded_inline(9, &[&hdr], b"", false),
        Ok(Some(0))
    );
    client.conn.app_done(9);
    let f9 = client.output();
    assert_eq!(f9.len(), 1);
    assert!(f9[0].header.has(frame::END_STREAM));

    // 5. Restore large window and verify multi-frame body (> peer_max_frame)
    // and stream vs connection window exhaustion fallback.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 1, 0, 0]); // initial window = 65,536
    client.output();
    client.frame(frame::WINDOW_UPDATE, 0, 0, &65_536u32.to_be_bytes());
    client.output();

    // Stream 11: 40,000-byte body splits cleanly into 3 DATA frames.
    client.get(11);
    client.events();
    let multi: Vec<u8> = (0..40_000usize).map(|i| ((i * 19) % 251) as u8).collect();
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(11, &[&hdr], &multi, false),
        Ok(Some(40_000))
    );
    client.conn.app_done(11);
    let f11 = client.output();
    assert_eq!(f11.len(), 4);
    assert_eq!(f11[1].payload.len(), 16_384);
    assert_eq!(f11[2].payload.len(), 16_384);
    assert_eq!(f11[3].payload.len(), 7_232);
    assert!(f11[3].header.has(frame::END_STREAM));
    let mut reassembled = Vec::new();
    for f in &f11[1..] {
        reassembled.extend_from_slice(&f.payload);
    }
    assert_eq!(reassembled, multi);

    // 6. Tight stream window fallback: set stream initial window to 100 bytes
    // while connection window is still large (> 90,000), verify Ok(None) and
    // clean fallback to send_preencoded_response + queue_data + queue_end.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 100]);
    client.output();
    client.get(13);
    client.events();
    let body_150 = vec![b'q'; 150];
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(13, &[&hdr], &body_150, false),
        Ok(None)
    );
    assert!(client.output().is_empty());
    // Seamless fallback on the exact same stream.
    assert!(client.conn.send_preencoded_response(13, &[&hdr], false));
    assert!(client.conn.queue_data(13, body_150.clone()));
    assert!(client.conn.queue_end(13, std::iter::empty()));
    client.conn.flush();
    let f13_a = client.output();
    assert_eq!(f13_a[1].payload.len(), 100);
    client.frame(frame::WINDOW_UPDATE, 0, 13, &50u32.to_be_bytes());
    client.conn.flush();
    let f13_b = client.output();
    assert_eq!(f13_b[0].payload.len(), 50);
    assert!(f13_b[0].header.has(frame::END_STREAM));
    client.conn.app_done(13);
    assert_eq!(client.conn.active_streams(), 0);

    // 7. Early response on stream with open request body (POST without END_STREAM)
    // matches RFC 9113 section 8.1: app_done emits RST_STREAM(NO_ERROR).
    let post_block = client.block(&post_fields());
    client.frame(frame::HEADERS, frame::END_HEADERS, 15, &post_block);
    client.events();
    assert_eq!(
        client
            .conn
            .send_preencoded_inline(15, &[&hdr], b"early", false),
        Ok(Some(5))
    );
    client.conn.app_done(15);
    assert_eq!(client.conn.active_streams(), 0);
    let f15 = client.output();
    assert_eq!(f15[0].header.kind, frame::HEADERS);
    assert_eq!(f15[1].header.kind, frame::DATA);
    assert!(f15[1].header.has(frame::END_STREAM));
    assert_eq!(rst_code(&f15, 15), Some(ErrorCode::NoError));

    // 8. OUTPUT_HIGH_WATER backpressure: fill connection output close to 256 KiB
    // without draining, then verify send_preencoded_inline returns Ok(None)
    // without exceeding OUTPUT_HIGH_WATER and resumes once output drains.
    let mut bp = Client::new();
    bp.output();
    // Grant huge flow-control windows so only OUTPUT_HIGH_WATER limits us.
    bp.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    bp.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    bp.output();

    let chunk_32k = vec![b'b'; 32 * 1024];
    let mut hit_high_water = false;
    // Open 8 streams up front before filling output past `INTAKE_PAUSE_WATER`
    // so this step directly tests `send_preencoded_inline`'s `OUTPUT_HIGH_WATER`
    // backpressure guard and resume on the 8th (256 KiB + framing > 256 KiB) stream.
    for i in 0..8u32 {
        bp.get(1 + i * 2);
    }
    bp.events();
    let mut next_sid = 1u32;
    for _ in 0..8 {
        match bp
            .conn
            .send_preencoded_inline(next_sid, &[&hdr], &chunk_32k, false)
        {
            Ok(Some(n)) => {
                assert_eq!(n, chunk_32k.len());
                assert!(
                    bp.conn.output_slice().len() <= OUTPUT_HIGH_WATER,
                    "output must never exceed OUTPUT_HIGH_WATER"
                );
                bp.conn.app_done(next_sid);
            }
            Ok(None) => {
                hit_high_water = true;
                assert!(
                    !bp.conn.wants_read(),
                    "declining above half OUTPUT_HIGH_WATER must pause intake"
                );
                // Drain output, then retry the exact same untouched stream!
                bp.output();
                assert!(bp.conn.wants_read());
                assert_eq!(
                    bp.conn
                        .send_preencoded_inline(next_sid, &[&hdr], &chunk_32k, false),
                    Ok(Some(chunk_32k.len()))
                );
                bp.conn.app_done(next_sid);
                bp.output();
                break;
            }
            Err(e) => panic!("unexpected error on stream {next_sid}: {e:?}"),
        }
        next_sid += 2;
    }
    assert!(hit_high_water, "must hit OUTPUT_HIGH_WATER within 512 KiB");
    assert_eq!(bp.conn.active_streams(), 0);

    // 9. Ready-queue parity: when another stream is already queued in `ready`,
    // `send_preencoded_inline` declines (`Ok(None)`) for non-empty bodies so
    // it never jumps ahead of queued streams.
    let mut queued = Client::new();
    queued.output();
    queued.get(1);
    queued.get(3);
    queued.events();
    assert!(queued.conn.send_preencoded_response(1, &[&hdr], false));
    assert!(queued.conn.queue_data(1, vec![b'a'; 1024]));
    assert!(queued.conn.queue_end(1, std::iter::empty()));
    assert_eq!(
        queued
            .conn
            .send_preencoded_inline(3, &[&hdr], b"jump", false),
        Ok(None),
        "must not bypass non-empty ready queue"
    );
    queued.conn.flush();
    queued.conn.app_done(1);
    assert_eq!(
        queued
            .conn
            .send_preencoded_inline(3, &[&hdr], b"now-ok", false),
        Ok(Some(6))
    );
    queued.conn.app_done(3);
    queued.output();
    assert_eq!(queued.conn.active_streams(), 0);
}

#[test]
fn baseline_h2_dynamic_hpack_wire_footprint_and_rfc_round_trip() {
    let mut client = Client::new();
    client.output();
    // Grant large windows so 200 pipelined requests complete inline without stall.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    client.frame(
        frame::WINDOW_UPDATE,
        0,
        0,
        &(2 * 1024 * 1024u32).to_be_bytes(),
    );
    client.output();

    let epoch = 1_766_467_200i64;
    let body = b"ok";
    let resp_fields: [(&[u8], &[u8]); 3] = [
        (b"content-type", b"text/plain"),
        (b"content-length", b"2"),
        (b"alt-svc", b"h3=\":443\"; ma=2592000"),
    ];

    let mut steady_wire_total = 0usize;
    let mut steady_count = 0usize;
    let mut next_sid = 1u32;

    for i in 0..100usize {
        let cur_epoch = if i < 60 { epoch } else { epoch + 1 };
        let expected_date = crate::hpack::imf_fixdate_at(cur_epoch);
        let req_block = client.block(&get_fields("/baseline2"));
        let mut wire_in = Vec::new();
        frame::write_header(
            &mut wire_in,
            req_block.len(),
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            next_sid,
        );
        wire_in.extend_from_slice(&req_block);

        let mut handled = false;
        let used = client
            .conn
            .recv_with_fast_path(&wire_in, client.now, |_req, resp| {
                handled = resp.send_dynamic_headers_with_date(
                    200,
                    resp_fields.iter().copied(),
                    Some(cur_epoch),
                    Some(body),
                );
            });
        assert_eq!(used, wire_in.len());
        assert!(handled);
        assert_eq!(client.conn.active_streams(), 0);

        let raw_len = client.conn.pending_output_len();
        // Steady-state requests within an epoch (after warmup requests 0..3 and 60..63).
        if (4..60).contains(&i) || i >= 64 {
            // 9B HEADERS hdr + 5B dynamic HPACK + 9B DATA hdr + 2B body = 25 B/req!
            assert_eq!(
                raw_len, 25,
                "expected 25 B/req steady-state baseline-h2 wire size at req {i}, got {raw_len}"
            );
            steady_wire_total += raw_len;
            steady_count += 1;
        }
        let frames = client.output();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].header.kind, frame::HEADERS);
        let decoded = client.fields(&frames[0].payload);
        assert_eq!(
            decoded,
            [
                (":status".into(), "200".into()),
                ("content-type".into(), "text/plain".into()),
                ("content-length".into(), "2".into()),
                ("alt-svc".into(), "h3=\":443\"; ma=2592000".into()),
                (
                    "date".into(),
                    std::str::from_utf8(&expected_date).unwrap().into()
                ),
            ]
        );
        assert_eq!(frames[1].header.kind, frame::DATA);
        assert!(frames[1].header.has(frame::END_STREAM));
        assert_eq!(frames[1].payload, body);
        next_sid += 2;
    }

    let avg_steady = steady_wire_total as f64 / steady_count as f64;
    assert!(
        (23.0..=28.0).contains(&avg_steady),
        "steady-state baseline-h2 wire bytes/req {avg_steady:.2} outside 23..=28 target"
    );
    assert_eq!(client.conn.take_direct_drained(), 100 * body.len());

    // Peer shrinks SETTINGS_HEADER_TABLE_SIZE to 0, then restores 256:
    // table size updates MUST flush at byte 0 of send_dynamic_headers and
    // table size 0 must emit zero dynamic insertions.
    client.frame(frame::SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0]);
    client.output(); // SETTINGS ACK
    let req_zero = client.block(&get_fields("/zero-table"));
    let mut wire_in = Vec::new();
    frame::write_header(
        &mut wire_in,
        req_zero.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        next_sid,
    );
    wire_in.extend_from_slice(&req_zero);
    let mut zero_ok = false;
    client
        .conn
        .recv_with_fast_path(&wire_in, client.now, |_req, resp| {
            zero_ok = resp.send_dynamic_headers(
                200,
                &[
                    (b"content-type", b"text/plain"),
                    (b"set-cookie", b"sid=secret"),
                ],
                Some(b"ok"),
            );
        });
    assert!(zero_ok);
    let frames = client.output();
    assert_eq!(frames[0].payload[0], 0x20, "size update to 0 at byte 0");
    let decoded = client.fields(&frames[0].payload);
    assert_eq!(
        decoded,
        [
            (":status".into(), "200".into()),
            ("content-type".into(), "text/plain".into()),
            ("set-cookie".into(), "sid=secret".into()),
        ]
    );
    assert!(client.decoder.table().is_empty());
    assert_eq!(client.decoder.table().max(), 0);
    next_sid += 2;

    // Declined send_dynamic_headers (body > peer window) MUST NOT mutate
    // encoder dynamic table or lose pending table size updates!
    client.frame(frame::SETTINGS, 0, 0, &[0, 1, 0, 0, 1, 0]); // table size = 256
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 4]); // initial stream window = 4
    client.output(); // SETTINGS ACKs
    let req_decline = client.block(&get_fields("/decline"));
    let mut wire_decline = Vec::new();
    frame::write_header(
        &mut wire_decline,
        req_decline.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        next_sid,
    );
    wire_decline.extend_from_slice(&req_decline);
    let mut declined = false;
    client
        .conn
        .recv_with_fast_path(&wire_decline, client.now, |_req, resp| {
            assert!(!resp.send_dynamic_headers(
                200,
                &[(b"x-should-not-index", b"nope")],
                Some(b"12345678"),
            ));
            assert!(!resp.is_handled());
            declined = true;
        });
    assert!(declined);
    assert!(client.output().is_empty());
    // Falls back cleanly to Event::Request and still flushes the pending 256-byte size update!
    let evs = client.events();
    assert!(matches!(evs.as_slice(), [Event::Request { stream, .. }] if *stream == next_sid));
    assert!(
        client
            .conn
            .send_response(next_sid, 200, std::iter::empty(), true)
    );
    client.conn.app_done(next_sid);
    let f_fb = client.output();
    assert_eq!(f_fb[0].payload[0] & 0xe0, 0x20, "pending update preserved");
    let _ = client.fields(&f_fb[0].payload);
    assert_eq!(client.decoder.table().max(), 256);
    assert!(
        !client
            .decoder
            .table()
            .iter()
            .any(|(n, _)| n == b"x-should-not-index")
    );
}

#[test]
fn segmented_output_zero_copy_vectored_16k_tls_records_and_partial_advance() {
    use std::io::IoSlice;

    let mut client = Client::new();
    client.output();
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    client.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    client.output();

    // 45,000-byte shared static asset sent inline zero-copy via send_dynamic_shared.
    let asset: Arc<[u8]> = Arc::from(
        (0..45_000usize)
            .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let asset_base = asset.as_ptr() as usize;
    let asset_end = asset_base + asset.len();

    let req = client.block(&get_fields("/bundle.js"));
    let mut wire_in = Vec::new();
    frame::write_header(
        &mut wire_in,
        req.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
    );
    wire_in.extend_from_slice(&req);

    let mut sent = false;
    client
        .conn
        .recv_with_fast_path(&wire_in, client.now, |_req, resp| {
            sent = resp.send_dynamic_shared(
                200,
                &[
                    (b"content-type", b"application/javascript"),
                    (b"content-length", b"45000"),
                ],
                Some(Arc::clone(&asset)),
            );
        });
    assert!(sent);
    assert_eq!(client.conn.active_streams(), 0);
    assert!(client.conn.has_buffered_output());

    // Drain via fill_output_slices with mixed partial advances (simulating
    // multi record vectored TLS writes and partial socket drains).
    let mut reassembled_wire = Vec::new();
    let mut saw_zero_copy_ptr = false;
    let mut saw_multi_record_batch = false;
    let initial_pending = client.conn.pending_output_len();
    assert!(initial_pending > 2 * TLS_RECORD_CHUNK);
    let partial_steps = [20_000usize, 7, 13, 509, 16_384, 4096, 16_384, 16_384];
    let mut step_idx = 0usize;

    while client.conn.has_buffered_output() {
        let mut iov = [IoSlice::new(&[]); 16];
        let n_slices = client.conn.fill_output_slices(&mut iov);
        assert!(n_slices > 0);
        let chunk_bytes: usize = iov[..n_slices].iter().map(|s| s.len()).sum();
        assert!(
            chunk_bytes <= OUTPUT_HIGH_WATER,
            "fill_output_slices must cap at OUTPUT_HIGH_WATER, got {chunk_bytes}"
        );
        if step_idx == 0 {
            assert_eq!(
                chunk_bytes, initial_pending,
                "first fill_output_slices must span all pending segments across multiple 16 KiB records"
            );
            assert!(
                n_slices >= 4,
                "expected multiple IoSlices across HEADERS and 3 DATA frames, got {n_slices}"
            );
            saw_multi_record_batch = true;
        }
        for s in &iov[..n_slices] {
            let ptr = s.as_ptr() as usize;
            if ptr >= asset_base && ptr + s.len() <= asset_end && !s.is_empty() {
                saw_zero_copy_ptr = true;
            }
        }
        let step = partial_steps[step_idx % partial_steps.len()].min(chunk_bytes);
        step_idx += 1;
        let mut left = step;
        for s in &iov[..n_slices] {
            if left == 0 {
                break;
            }
            let take = s.len().min(left);
            reassembled_wire.extend_from_slice(&s[..take]);
            left -= take;
        }
        client.conn.advance_output(step);
    }

    assert!(
        saw_zero_copy_ptr,
        "IoSlice must point directly into Arc<[u8]> without copying payload"
    );
    assert!(
        saw_multi_record_batch,
        "expected multi record vectored batch spanning > 16 KiB in a single fill_output_slices call"
    );
    assert!(client.conn.output_slice().is_empty());

    // Parse every frame from reassembled wire bytes and verify body integrity.
    let mut rest = reassembled_wire.as_slice();
    let mut body_out = Vec::new();
    let mut saw_headers = false;
    let mut saw_end = false;
    while rest.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        let payload = &rest[HEADER_LEN..end];
        rest = &rest[end..];
        match hdr.kind {
            frame::HEADERS => {
                let fields = client.fields(payload);
                assert_eq!(fields[0], (":status".into(), "200".into()));
                saw_headers = true;
            }
            frame::DATA => {
                body_out.extend_from_slice(payload);
                saw_end |= hdr.has(frame::END_STREAM);
            }
            _ => {}
        }
    }
    assert!(rest.is_empty());
    assert!(saw_headers && saw_end);
    assert_eq!(body_out.as_slice(), asset.as_ref());

    // Verify legacy `output()` linearizes segmented shared data and stays
    // consistent after `std::mem::take(conn.output())`.
    let req2 = client.block(&get_fields("/bundle2.js"));
    let mut wire2 = Vec::new();
    frame::write_header(
        &mut wire2,
        req2.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        3,
    );
    wire2.extend_from_slice(&req2);
    client
        .conn
        .recv_with_fast_path(&wire2, client.now, |_req, resp| {
            assert!(resp.send_dynamic_shared(200, &[], Some(Arc::clone(&asset))));
        });
    let frames = client.output();
    assert_eq!(frames.len(), 4, "1 HEADERS + 3 DATA frames");
    assert_eq!(client.conn.pending_output_len(), 0);
    assert!(client.conn.output_slice().is_empty());
}

#[test]
fn credit_aware_non_poisoning_scheduler_and_batched_drained_prevent_starvation() {
    let mut client = Client::new();
    client.output();
    // Connection window = 1 MiB; per-stream initial window = 65,535 (default).
    client.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    client.output();

    let send_fast =
        |client: &mut Client,
         sid: u32,
         path: &str,
         on_fast: &mut dyn FnMut(&FastH2Request<'_>, &mut FastH2Responder<'_>)| {
            let block = client.block(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.test"),
                (":path", path),
            ]);
            let mut wire = Vec::new();
            frame::write_header(
                &mut wire,
                block.len(),
                frame::HEADERS,
                frame::END_HEADERS | frame::END_STREAM,
                sid,
            );
            wire.extend_from_slice(&block);
            assert_eq!(
                client.conn.recv_with_fast_path(&wire, client.now, on_fast),
                wire.len()
            );
        };

    // 1. Stream 1: large 70 KiB static file exceeds 65,535 initial stream window,
    // so it queues into `ready` with app_done=true.
    let large: Arc<[u8]> = Arc::from(vec![b'L'; 70_000]);
    send_fast(&mut client, 1, "/vendor.js.br", &mut |_req, resp| {
        assert!(resp.send_dynamic_shared(200, &[], Some(Arc::clone(&large))));
    });
    assert_eq!(client.conn.active_streams(), 1);
    assert!(client.conn.has_pending_output());

    // 2. While stream 1 is queued in `ready`, small inline responses MUST NOT
    // be poisoned — they complete directly inline up to the bounded fairness
    // head-age cap (16) and byte burst (64 KiB), then STOP bypassing so
    // stream 1 can never starve!
    let small_body = vec![b's'; 512];
    let mut inline_bypassed = 0usize;
    let mut stopped_by_fairness = false;
    let mut next_sid = 3u32;

    for _ in 0..24 {
        send_fast(&mut client, next_sid, "/small.json", &mut |_req, resp| {
            if resp.can_try_inline() && resp.send_dynamic_headers(200, &[], Some(&small_body)) {
                inline_bypassed += 1;
            } else {
                stopped_by_fairness = true;
                // Decline cleanly; test will handle slow fallback below.
            }
        });
        // Drain any fallback Event::Request on the slow path cleanly.
        for ev in client.events() {
            if let Event::Request { stream, .. } = ev {
                assert!(
                    client
                        .conn
                        .send_response(stream, 200, std::iter::empty(), true)
                );
                client.conn.app_done(stream);
            }
        }
        next_sid += 2;
    }

    assert_eq!(
        inline_bypassed, 16,
        "exactly BYPASS_MAX_HEAD_AGE (16) small inline responses may bypass before flush"
    );
    assert!(
        stopped_by_fairness,
        "scheduler must cap bypass streak to guarantee starvation-freedom for queued stream 1"
    );
    assert_eq!(
        client.conn.take_direct_drained(),
        inline_bypassed * small_body.len()
    );
    client.output();

    // 3. Flushing solo runnable stream 1 via `flush_batched()` uses the
    // work-conserving single-stream flush budget, draining the full available
    // 65,535-byte peer stream window in ONE pass, moving stream 1 into
    // `blocked`, resetting head-age, replenishing bypass credit, and
    // aggregating drained bytes WITHOUT emitting per-stream Event::Drained!
    client.conn.flush_batched();
    assert!(
        client.events().is_empty(),
        "flush_batched must NOT emit Event::Drained for app_done=true streams"
    );
    assert_eq!(client.conn.take_direct_drained(), 65_535);
    assert_eq!(client.conn.active_streams(), 1);
    assert!(!client.conn.has_runnable_output());
    assert!(client.conn.has_pending_output());
    client.output();

    // Small inline response is immediately allowed again after stream 1 was serviced!
    let mut resumed_inline = false;
    send_fast(
        &mut client,
        next_sid,
        "/small-after-flush",
        &mut |_req, resp| {
            assert!(resp.can_try_inline());
            resumed_inline = resp.send_dynamic_headers(200, &[], Some(&small_body));
        },
    );
    assert!(resumed_inline);
    assert_eq!(client.conn.take_direct_drained(), small_body.len());
    client.output();
    next_sid += 2;

    // 4. While stream 1 is window-blocked (in `blocked`, NOT `ready`), unlimited
    // small inline responses run unpoisoned while stream 1 waits on WINDOW_UPDATE!
    client.conn.flush_batched();
    assert_eq!(client.conn.take_direct_drained(), 0);
    assert_eq!(client.conn.active_streams(), 1);
    assert!(client.events().is_empty());

    // 30 consecutive small inline responses succeed while stream 1 is stream-blocked!
    for _ in 0..30 {
        let mut ok = false;
        send_fast(&mut client, next_sid, "/unpoisoned", &mut |_req, resp| {
            assert!(resp.can_try_inline());
            ok = resp.send_dynamic_headers(200, &[], Some(&small_body));
        });
        assert!(
            ok,
            "stream-blocked stream 1 must never poison inline responses"
        );
        next_sid += 2;
    }
    assert_eq!(client.conn.take_direct_drained(), 30 * small_body.len());
    client.output();

    // 5. Grant remaining WINDOW_UPDATE for stream 1 -> finishes cleanly and
    // auto-reclaims to 0 active streams with zero Event::Drained churn.
    client.frame(frame::WINDOW_UPDATE, 0, 1, &10_000u32.to_be_bytes());
    client.conn.flush_batched();
    assert!(client.events().is_empty());
    assert_eq!(client.conn.take_direct_drained(), 70_000 - 65_535);
    assert_eq!(client.conn.active_streams(), 0);
    assert!(!client.conn.has_pending_output());
    client.output();

    // 6. Non-app_done normal streams MUST still emit Event::Drained under flush_batched!
    client.get(next_sid);
    client.events();
    assert!(
        client
            .conn
            .send_response(next_sid, 200, std::iter::empty(), false)
    );
    assert!(client.conn.queue_data(next_sid, vec![b'n'; 128]));
    assert!(client.conn.queue_end(next_sid, std::iter::empty()));
    client.conn.flush_batched();
    assert!(matches!(
        client.events().as_slice(),
        [Event::Drained { stream, bytes: 128 }] if *stream == next_sid
    ));
    assert_eq!(client.conn.take_direct_drained(), 0);
    client.conn.app_done(next_sid);
    client.output();
    assert_eq!(client.conn.active_streams(), 0);

    // 7. Byte-credit bound (BYPASS_INITIAL_BURST = 64 KiB) halts bypass even
    // when fewer than 16 responses have bypassed, and `queue_dynamic_with_date`
    // unconditionally commits a declined response with exact wire-order HPACK.
    let sid_q = next_sid + 2;
    send_fast(&mut client, sid_q, "/large-queued", &mut |_req, resp| {
        assert!(resp.send_dynamic_shared_with_date(
            200,
            [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
            Some(1_766_467_300),
            Some(Arc::clone(&large)),
        ));
    });
    assert_eq!(client.conn.active_streams(), 1);
    let med = vec![b'm'; 24 * 1024];
    let mut bypassed_med = 0usize;
    let mut queued_via_fallback = 0usize;
    let mut cur_sid = sid_q + 2;
    for _ in 0..4 {
        send_fast(&mut client, cur_sid, "/med", &mut |_req, resp| {
            if resp.send_dynamic_headers_with_date(
                200,
                [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                Some(1_766_467_300),
                Some(&med),
            ) {
                bypassed_med += 1;
            } else {
                // Commit unconditionally via queue_dynamic_with_date (no Event::Request!).
                resp.queue_dynamic_with_date(
                    200,
                    [(&b"content-type"[..], &b"application/octet-stream"[..])].into_iter(),
                    Some(1_766_467_300),
                    Some(Arc::from(med.as_slice())),
                );
                queued_via_fallback += 1;
            }
        });
        cur_sid += 2;
    }
    // 2 * 24 KiB = 48 KiB <= 64 KiB fits; 3rd (72 KiB > 64 KiB) MUST NOT bypass!
    assert_eq!(bypassed_med, 2);
    assert_eq!(queued_via_fallback, 2);
    assert!(
        client.events().is_empty(),
        "queue_dynamic_with_date must never fall back to Event::Request"
    );
    assert_eq!(client.conn.take_direct_drained(), 2 * med.len());
    // Drain all queued streams to completion and verify all HEADERS decode cleanly.
    client.frame(frame::WINDOW_UPDATE, 0, sid_q, &10_000u32.to_be_bytes());
    let mut total_wire = Vec::new();
    for _ in 0..32 {
        client.conn.flush_batched();
        while !client.conn.output_slice().is_empty() {
            let n = client.conn.output_slice().len();
            total_wire.extend_from_slice(client.conn.output_slice());
            client.conn.advance_output(n);
        }
    }
    assert_eq!(client.conn.active_streams(), 0);
    assert_eq!(
        client.conn.take_direct_drained(),
        large.len() + 2 * med.len()
    );
    assert!(client.events().is_empty());
    // Decode every HEADERS frame in wire order to prove HPACK lockstep across
    // inline dynamic + queued dynamic + batched flush.
    let mut rest = total_wire.as_slice();
    let mut decoded_headers = 0usize;
    while rest.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        let payload = &rest[HEADER_LEN..end];
        rest = &rest[end..];
        if hdr.kind == frame::HEADERS {
            let f = client.fields(payload);
            assert_eq!(f[0], (":status".into(), "200".into()));
            decoded_headers += 1;
        }
    }
    assert!(rest.is_empty());
    assert_eq!(decoded_headers, 5);
}

#[test]
fn recv_with_fast_path_clears_batch_trace_on_normal_error_and_panic() {
    // 1. Normal inline fast path: both rx and tx trace entries use the batch
    // timestamp and batch mode is cleared before returning.
    let mut client = Client::new();
    client.output();
    assert!(!client.conn.trace().batch_active());

    let batch_now = client.conn.trace().start() + Duration::from_millis(123);
    let block = client.block(&get_fields("/batch-trace"));
    let mut wire = Vec::new();
    frame::write_header(
        &mut wire,
        block.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
    );
    wire.extend_from_slice(&block);

    let mut answered = false;
    let used = client
        .conn
        .recv_with_fast_path(&wire, batch_now, |_req, resp| {
            answered = resp.send_dynamic_headers(200, &[], Some(b"ok"));
        });
    assert_eq!(used, wire.len());
    assert!(answered);
    assert!(
        !client.conn.trace().batch_active(),
        "batch trace must be cleared after normal recv_with_fast_path"
    );
    let rendered = client.conn.trace().render();
    assert!(
        rendered.contains("+  123.000ms rx HEADERS stream=1"),
        "rx frame trace should reuse batch_now:\n{rendered}"
    );
    assert!(
        rendered.contains("+  123.000ms tx HEADERS stream=1 status=200"),
        "inline tx response trace should reuse batch_now:\n{rendered}"
    );

    // 2. Panic inside on_fast callback: guard Drop still clears batch trace.
    let block_panic = client.block(&get_fields("/panic-trace"));
    let mut wire_panic = Vec::new();
    frame::write_header(
        &mut wire_panic,
        block_panic.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        3,
    );
    wire_panic.extend_from_slice(&block_panic);

    let panic_now = client.conn.trace().start() + Duration::from_millis(234);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = client
            .conn
            .recv_with_fast_path(&wire_panic, panic_now, |_req, _resp| {
                panic!("simulated inline handler panic");
            });
    }));
    assert!(caught.is_err());
    assert!(
        !client.conn.trace().batch_active(),
        "batch trace must be cleared when recv_with_fast_path unwinds"
    );

    // 3. Protocol error early return: oversized frame fails connection and
    // still clears batch trace while stamping GOAWAY with batch_now.
    let mut bad_frame = Vec::new();
    frame::write_header(
        &mut bad_frame,
        (MIN_FRAME_SIZE + 1) as usize,
        frame::DATA,
        0,
        5,
    );
    let err_now = client.conn.trace().start() + Duration::from_millis(345);
    let used_err = client
        .conn
        .recv_with_fast_path(&bad_frame, err_now, |_req, _resp| {});
    assert_eq!(used_err, bad_frame.len());
    assert!(matches!(
        client.conn.failure(),
        Some((ErrorCode::FrameSize, _))
    ));
    assert!(
        !client.conn.trace().batch_active(),
        "batch trace must be cleared after protocol error in recv_with_fast_path"
    );
    let err_rendered = client.conn.trace().render();
    assert!(
        err_rendered.contains("+  345.000ms tx GOAWAY"),
        "error GOAWAY trace should reuse batch_now:\n{err_rendered}"
    );
}

#[test]
fn runnable_only_scheduler_preserves_multi_stream_fairness_and_work_conserving_solo_flush() {
    let mut client = Client::new();
    // Large windows so solo-stream and multi-stream scheduling can be measured directly.
    client.frame(
        frame::SETTINGS,
        0,
        0,
        &[0, 4, 0, 4, 0, 0], // INITIAL_WINDOW_SIZE = 256 KiB
    );
    client.frame(frame::WINDOW_UPDATE, 0, 0, &(1u32 << 20).to_be_bytes());
    client.output();

    // 1. Solo large stream (67,294 B, matching vendor.js.br) queued via slow path
    // drains completely in ONE flush_batched() call!
    client.get(1);
    client.events();
    let vendor: Arc<[u8]> = Arc::from(vec![b'V'; 67_294]);
    assert!(client.conn.send_response(1, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data_shared(1, Arc::clone(&vendor), 0));
    assert!(client.conn.queue_end(1, std::iter::empty()));
    assert!(client.conn.has_runnable_output());
    client.conn.flush_batched();
    let frames = client.output();
    let data_bytes: usize = frames
        .iter()
        .filter(|f| f.header.kind == frame::DATA && f.header.stream == 1)
        .map(|f| f.payload.len())
        .sum();
    assert_eq!(
        data_bytes, 67_294,
        "solo runnable stream must drain full 67,294 B in one work-conserving flush"
    );
    assert!(frames.last().unwrap().header.has(frame::END_STREAM));
    client.conn.app_done(1);
    assert_eq!(client.conn.active_streams(), 0);

    // 2. Two runnable streams (>= 2) enforce finish-oriented 80 KiB
    // MAX_STREAM_BURST round robin interleaving while filling up to the 256 KiB
    // multi round flush watermark!
    client.get(3);
    client.get(5);
    client.events();
    assert!(client.conn.send_response(3, 200, std::iter::empty(), false));
    assert!(client.conn.send_response(5, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data(3, vec![b'A'; 160 * 1024]));
    assert!(client.conn.queue_end(3, std::iter::empty()));
    assert!(client.conn.queue_data(5, vec![b'B'; 160 * 1024]));
    assert!(client.conn.queue_end(5, std::iter::empty()));
    client.output();

    client.conn.flush();
    let frames = client.output();
    let data_frames: Vec<(u32, usize)> = frames
        .iter()
        .filter(|f| f.header.kind == frame::DATA)
        .map(|f| (f.header.stream, f.payload.len()))
        .collect();
    assert_eq!(
        data_frames,
        vec![
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (5, 16 * 1024),
            (5, 16 * 1024),
            (5, 16 * 1024),
            (5, 16 * 1024),
            (5, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
            (3, 16 * 1024),
        ],
        "multi round flush must fill up to 256 KiB watermark while interleaving strictly at 80 KiB MAX_STREAM_BURST"
    );
    // Finish streams 3 and 5 before testing isolated blocked-queue boundedness.
    for _ in 0..4 {
        client.conn.flush();
        client.output();
    }
    client.conn.app_done(3);
    client.conn.app_done(5);
    assert_eq!(client.conn.active_streams(), 0);

    // 3. Repeated per-stream window exhaustion + WINDOW_UPDATE keeps `blocked` bounded.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 100]); // stream window = 100
    client.get(7);
    client.events();
    assert!(client.conn.send_response(7, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data(7, vec![b'Z'; 2_000]));
    assert!(client.conn.queue_end(7, std::iter::empty()));
    for _ in 0..20 {
        client.conn.flush();
        client.output();
        client.frame(frame::WINDOW_UPDATE, 0, 7, &100u32.to_be_bytes());
    }
    client.conn.flush();
    client.output();
    assert!(
        client.conn.blocked.len() <= 1,
        "blocked queue must never accumulate duplicates across per-stream WINDOW_UPDATE cycles"
    );
    client.conn.app_done(7);
}

#[test]
fn indexed_field_plan_replay_and_altsvc_frame_respect_rfc_and_epochs() {
    use super::fast::{AdmissionHint, IndexedFieldPlan};

    let mut client = Client::new();
    client.output();
    let mut dec = Decoder::new(4096);
    let epoch = 1_766_467_200i64;
    let fields: [(&[u8], &[u8]); 1] = [(b"content-type", b"text/plain")];

    let mut captured: Option<IndexedFieldPlan> = None;
    let mut sid = 1u32;
    for _ in 0..6 {
        let block = client.block(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "plan.test"),
            (":path", "/baseline2"),
        ]);
        let mut wire = Vec::new();
        frame::write_header(
            &mut wire,
            block.len(),
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            sid,
        );
        wire.extend_from_slice(&block);
        client
            .conn
            .recv_with_fast_path(&wire, client.now, |_req, resp| {
                let ok = if let Some(plan) = captured.as_ref()
                    && plan.date_epoch() == Some(epoch)
                    && resp.send_indexed_plan_inline(plan, Some(b"2"))
                {
                    true
                } else {
                    let mut next_plan = None;
                    let sent = resp.send_dynamic_headers_with_date_plan(
                        200,
                        fields.iter().copied(),
                        Some(epoch),
                        Some(b"2"),
                        &mut next_plan,
                    );
                    if next_plan.is_some() {
                        captured = next_plan;
                    }
                    sent
                };
                assert!(ok);
                if sid == 1 {
                    assert!(resp.send_altsvc(b"https://plan.test", b"h3=\":443\"; ma=86400"));
                }
            });
        let frames = client.output();
        assert_eq!(frames[0].header.kind, frame::HEADERS);
        let mut list = FieldList::default();
        dec.decode(&frames[0].payload, 64 * 1024, &mut list)
            .unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(frames[1].header.kind, frame::DATA);
        assert_eq!(frames[1].payload, b"2");
        if sid == 1 {
            // Stream 1 HEADERS + DATA arrive strictly BEFORE stream 0 ALTSVC!
            assert_eq!(frames.len(), 3);
            assert_eq!(frames[2].header.kind, frame::ALTSVC);
            assert_eq!(frames[2].header.stream, 0);
        } else if captured.is_some() && sid >= 9 {
            // Steady-state 22 B/req: 9+3 HEADERS + 9+1 DATA!
            let total_wire: usize = frames.iter().map(|f| 9 + f.payload.len()).sum();
            assert_eq!(total_wire, 22);
        }
        sid += 2;
    }

    let plan = captured.expect("must capture indexed plan");
    // SETTINGS_HEADER_TABLE_SIZE=0 immediately invalidates the plan.
    client.frame(frame::SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0]);
    client.output();
    let block = client.block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "plan.test"),
        (":path", "/static.js"),
    ]);
    let mut wire = Vec::new();
    frame::write_header(
        &mut wire,
        block.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        sid,
    );
    wire.extend_from_slice(&block);
    let body: Arc<[u8]> = Arc::from(&b"console.log(1);"[..]);
    client
        .conn
        .recv_with_fast_path(&wire, client.now, |_req, resp| {
            assert!(!resp.send_indexed_plan_inline(&plan, Some(b"2")));
            assert!(!resp.send_indexed_plan_shared(&plan, Some(Arc::clone(&body))));
            let mut new_plan = None;
            assert!(resp.send_dynamic_shared_with_date_hint(
                200,
                fields.iter().copied(),
                Some(epoch),
                AdmissionHint::StableRepresentation,
                Some(Arc::clone(&body)),
                &mut new_plan,
            ));
            assert!(
                new_plan.is_none(),
                "HEADER_TABLE_SIZE=0 must not produce indexed plan for non-static fields"
            );
        });
    let frames = client.output();
    let mut list = FieldList::default();
    dec.decode(&frames[0].payload, 64 * 1024, &mut list)
        .unwrap();
    assert_eq!(list.len(), 3);
    assert!(dec.table().is_empty());
}

#[test]
fn fill_output_slices_capped_empty_inline_mixed_shared_and_byte_conservation() {
    use std::io::IoSlice;

    let mut client = Client::new();
    // Drain server preface so queue starts empty.
    client.output();
    assert_eq!(client.conn.pending_output_len(), 0);

    // 1. Empty output queue -> (0, 0).
    {
        let mut iov = [IoSlice::new(&[]); 8];
        assert_eq!(
            client.conn.fill_output_slices_capped(&mut iov, 128 * 1024),
            (0, 0)
        );
        assert_eq!(
            client.conn.fill_output_slices_capped(&mut [], 128 * 1024),
            (0, 0)
        );
    }

    // Raise windows for inline + shared tests.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    client.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    client.output();

    // 2. Pure inline single-slice fast path (uncapped, zero cap, empty dst, mid-inline cap).
    let inline_body = vec![b'I'; 4_096];
    let req1 = client.block(&get_fields("/inline"));
    let mut wire1 = Vec::new();
    frame::write_header(
        &mut wire1,
        req1.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
    );
    wire1.extend_from_slice(&req1);
    client
        .conn
        .recv_with_fast_path(&wire1, client.now, |_req, resp| {
            assert!(resp.send_dynamic_headers(200, &[], Some(&inline_body)));
        });
    let total_inline = client.conn.pending_output_len();
    assert!(total_inline > 4_096);
    {
        let mut iov = [IoSlice::new(&[]); 8];
        assert_eq!(client.conn.fill_output_slices_capped(&mut iov, 0), (0, 0));
        assert_eq!(
            client.conn.fill_output_slices_capped(&mut [], total_inline),
            (0, 0)
        );
        let (n_full, bytes_full) = client
            .conn
            .fill_output_slices_capped(&mut iov, total_inline + 64);
        assert_eq!((n_full, bytes_full), (1, total_inline));
        assert_eq!(iov[0].len(), total_inline);
    }

    // Drain mid-inline with uneven caps and verify exact wire conservation.
    let mut inline_wire = Vec::new();
    let inline_caps = [7usize, 13, 509, 1_500, 10_000];
    let mut cap_idx = 0usize;
    while client.conn.has_buffered_output() {
        let cap = inline_caps[cap_idx % inline_caps.len()];
        cap_idx += 1;
        let expected = client.conn.pending_output_len().min(cap);
        let got = {
            let mut iov = [IoSlice::new(&[]); 8];
            let (n, got) = client.conn.fill_output_slices_capped(&mut iov, cap);
            assert_eq!(n, 1, "pure inline path must return a single IoSlice");
            assert_eq!(got, expected);
            assert_eq!(iov[0].len(), got);
            inline_wire.extend_from_slice(&iov[0]);
            got
        };
        client.conn.advance_output(got);
    }
    assert_eq!(inline_wire.len(), total_inline);
    // Parse and verify inline response body intact.
    let mut rest = inline_wire.as_slice();
    let mut body_seen = Vec::new();
    while rest.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        if hdr.kind == frame::DATA {
            body_seen.extend_from_slice(&rest[HEADER_LEN..end]);
        }
        rest = &rest[end..];
    }
    assert!(rest.is_empty());
    assert_eq!(body_seen, inline_body);

    // 3. Mixed inline + shared zero-copy segments capped mid-inline, mid-shared,
    //    at exact boundaries, and by `out.len()`.
    let shared: Arc<[u8]> = Arc::from(
        (0..45_000usize)
            .map(|i| ((i.wrapping_mul(37) + 11) % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let shared_base = shared.as_ptr() as usize;
    let shared_end = shared_base + shared.len();

    let req2 = client.block(&get_fields("/shared-capped"));
    let mut wire2 = Vec::new();
    frame::write_header(
        &mut wire2,
        req2.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        3,
    );
    wire2.extend_from_slice(&req2);
    client
        .conn
        .recv_with_fast_path(&wire2, client.now, |_req, resp| {
            assert!(resp.send_dynamic_shared(
                200,
                &[(b"content-type", b"application/octet-stream")],
                Some(Arc::clone(&shared)),
            ));
        });
    let total_mixed = client.conn.pending_output_len();
    assert!(total_mixed > shared.len());

    {
        let mut iov = [IoSlice::new(&[]); 8];
        // Cap mid-inline (inside the leading HEADERS frame before first shared segment).
        let (n_tiny, b_tiny) = client.conn.fill_output_slices_capped(&mut iov, 5);
        assert_eq!((n_tiny, b_tiny), (1, 5));
        assert_eq!(iov[0].len(), 5);

        // Cap mid-shared (across leading inline headers + partial first 16 KiB shared DATA).
        let (n_mid, b_mid) = client.conn.fill_output_slices_capped(&mut iov, 1_000);
        assert!(n_mid >= 2);
        assert_eq!(b_mid, 1_000);
        assert_eq!(iov[..n_mid].iter().map(|s| s.len()).sum::<usize>(), 1_000);
        assert!(iov[..n_mid].iter().all(|s| !s.is_empty()));

        // Cap by `out.len()` (2 slices) even when `max_bytes` is huge.
        let mut small_iov = [IoSlice::new(&[]); 2];
        let (n_two, b_two) = client
            .conn
            .fill_output_slices_capped(&mut small_iov, 128 * 1024);
        assert_eq!(n_two, 2);
        assert!(b_two > 0 && b_two < total_mixed);
        assert_eq!(small_iov[0].len() + small_iov[1].len(), b_two);
    }

    // Drain mixed output completely with varying caps and verify zero-copy pointers
    // and exact byte conservation against `advance_output`.
    let mut mixed_wire = Vec::new();
    let mut saw_zero_copy_ptr = false;
    let mixed_caps = [5usize, 9, 1_000, 16_384, 7, 12_345, 128 * 1024];
    let mut idx = 0usize;
    while client.conn.has_buffered_output() {
        let cap = mixed_caps[idx % mixed_caps.len()];
        idx += 1;
        let before = client.conn.pending_output_len();
        let got = {
            let mut iov = [IoSlice::new(&[]); 8];
            let (n, got) = client.conn.fill_output_slices_capped(&mut iov, cap);
            assert!(n > 0 && n <= iov.len());
            assert!(got > 0 && got <= cap && got <= before);
            let sum: usize = iov[..n].iter().map(|s| s.len()).sum();
            assert_eq!(sum, got);
            for s in &iov[..n] {
                assert!(!s.is_empty(), "must never emit empty IoSlice");
                let ptr = s.as_ptr() as usize;
                if ptr >= shared_base && ptr + s.len() <= shared_end {
                    saw_zero_copy_ptr = true;
                }
                mixed_wire.extend_from_slice(s);
            }
            got
        };
        client.conn.advance_output(got);
        assert_eq!(client.conn.pending_output_len(), before - got);
    }
    assert!(saw_zero_copy_ptr);
    assert_eq!(mixed_wire.len(), total_mixed);
    {
        let mut iov = [IoSlice::new(&[]); 8];
        assert_eq!(
            client.conn.fill_output_slices_capped(&mut iov, 128 * 1024),
            (0, 0)
        );
    }

    let mut rest2 = mixed_wire.as_slice();
    let mut shared_out = Vec::new();
    let mut saw_end2 = false;
    while rest2.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest2[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        if hdr.kind == frame::DATA {
            shared_out.extend_from_slice(&rest2[HEADER_LEN..end]);
            saw_end2 |= hdr.has(frame::END_STREAM);
        }
        rest2 = &rest2[end..];
    }
    assert!(rest2.is_empty());
    assert!(saw_end2);
    assert_eq!(shared_out.as_slice(), shared.as_ref());
}

#[test]
fn has_runnable_output_tracks_ready_windows_resets_and_connection_failure() {
    let mut client = Client::new();
    client.output();
    assert!(!client.conn.has_runnable_output());

    // 1. Stream queued with data is runnable; peer RST_STREAM makes it non-runnable
    //    even before `flush()` drains the stale stream ID from `ready`.
    client.get(1);
    client.events();
    assert!(client.conn.send_response(1, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data(1, vec![b'A'; 4096]));
    assert!(client.conn.queue_end(1, std::iter::empty()));
    assert!(client.conn.has_runnable_output());
    client.frame(
        frame::RST_STREAM,
        0,
        1,
        &ErrorCode::Cancel.to_u32().to_be_bytes(),
    );
    assert!(
        !client.conn.has_runnable_output(),
        "reset stream left in ready must not report runnable output"
    );
    client.conn.app_done(1);
    client.output();

    // 2. Peer SETTINGS_INITIAL_WINDOW_SIZE shrinking stream window to 0 makes a
    //    data-bearing stream non-runnable until WINDOW_UPDATE restores credit.
    client.get(3);
    client.events();
    assert!(client.conn.send_response(3, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data(3, vec![b'B'; 4096]));
    assert!(client.conn.queue_end(3, std::iter::empty()));
    assert!(client.conn.has_runnable_output());
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]); // INITIAL_WINDOW_SIZE = 0
    assert!(
        !client.conn.has_runnable_output(),
        "negative stream window delta must make ready data stream non-runnable"
    );
    client.frame(frame::WINDOW_UPDATE, 0, 3, &4096u32.to_be_bytes());
    assert!(client.conn.has_runnable_output());
    client.conn.flush();
    client.output();
    client.conn.app_done(3);
    assert!(!client.conn.has_runnable_output());

    // 3. Exhausting connection send_window via inline bypass blocks data-bearing
    //    streams in `ready`, while a zero-window END_STREAM stream stays runnable.
    client.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    client.output();
    client.get(5);
    client.events();
    assert!(client.conn.send_response(5, 200, std::iter::empty(), false));
    assert!(client.conn.queue_data(5, vec![b'C'; 4096]));
    assert!(client.conn.queue_end(5, std::iter::empty()));
    assert!(client.conn.has_runnable_output());

    // Drain remaining connection send_window (65,535 - 4096 = 61,439) via inline bypass.
    let rem_window = 65_535usize - 4096;
    let filler = vec![b'X'; rem_window];
    let req7 = client.block(&get_fields("/drain-win"));
    let mut wire7 = Vec::new();
    frame::write_header(
        &mut wire7,
        req7.len(),
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        7,
    );
    wire7.extend_from_slice(&req7);
    let mut bypassed = false;
    client
        .conn
        .recv_with_fast_path(&wire7, client.now, |_req, resp| {
            bypassed = resp.send_dynamic_headers(200, &[], Some(&filler));
        });
    assert!(bypassed);
    assert_eq!(client.conn.send_window, 0);
    assert!(
        !client.conn.has_runnable_output(),
        "data-only ready stream is not runnable once connection send_window reaches 0"
    );
    client.output();

    // A stream with empty END_STREAM requires 0 window (RFC 9113 section 6.9.1)
    // so `has_runnable_output` becomes true again.
    client.get(9);
    client.events();
    assert!(client.conn.send_response(9, 200, std::iter::empty(), false));
    assert!(client.conn.queue_end(9, std::iter::empty()));
    assert!(client.conn.has_runnable_output());

    // 4. Connection failure always reports false and stops `flush()` and
    //    `flush_batched()` from appending new DATA frames after fatal GOAWAY,
    //    while keeping the queued GOAWAY intact to drain via output slices.
    client.frame(frame::WINDOW_UPDATE, 0, 0, &4096u32.to_be_bytes());
    assert_eq!(client.conn.send_window, 4096);
    assert!(client.conn.has_runnable_output());
    let _ = client.output();
    let _ = client.conn.take_direct_drained();
    assert_eq!(client.conn.pending_output_len(), 0);

    client.conn.fail_connection(ErrorCode::EnhanceYourCalm);
    assert!(!client.conn.has_runnable_output());
    let _ = client.events();
    let goaway_len = client.conn.pending_output_len();
    assert_eq!(goaway_len, frame::HEADER_LEN + 8);

    client.conn.flush();
    assert_eq!(
        client.conn.pending_output_len(),
        goaway_len,
        "flush() must append 0 bytes after fail_connection"
    );
    assert_eq!(client.conn.send_window, 4096);
    assert_eq!(client.conn.take_direct_drained(), 0);
    assert!(client.events().is_empty());

    client.conn.flush_batched();
    assert_eq!(
        client.conn.pending_output_len(),
        goaway_len,
        "flush_batched() must append 0 bytes after fail_connection"
    );
    assert_eq!(client.conn.send_window, 4096);
    assert_eq!(client.conn.take_direct_drained(), 0);
    assert!(client.events().is_empty());

    // Late handler control operations after fatal connection failure must NOT
    // append WINDOW_UPDATE or RST_STREAM behind fatal GOAWAY, while app_done
    // still removes the stream entry cleanly.
    let active_before = client.conn.active_streams();
    client.conn.release(9, 1024);
    client.conn.reset(9, ErrorCode::Cancel);
    client.conn.app_done(9);
    assert_eq!(
        client.conn.pending_output_len(),
        goaway_len,
        "release/reset/app_done must append 0 bytes after fail_connection"
    );
    assert_eq!(client.conn.active_streams(), active_before - 1);

    // Fatal GOAWAY itself still drains cleanly through output slice APIs with
    // zero DATA frames appended behind it.
    let mut slices = [std::io::IoSlice::new(&[]); 4];
    let (count, offered) = client.conn.fill_output_slices_capped(&mut slices, 1024);
    assert!(count > 0);
    assert_eq!(offered, goaway_len);
    let mut wire = Vec::with_capacity(offered);
    for slice in &slices[..count] {
        wire.extend_from_slice(slice);
    }
    client.conn.advance_output(offered);
    assert_eq!(client.conn.pending_output_len(), 0);

    let header = FrameHeader::parse(wire[..frame::HEADER_LEN].try_into().unwrap());
    assert_eq!(header.kind, frame::GOAWAY);
    assert_eq!(header.stream, 0);
    assert_eq!(header.length as usize, 8);
    assert_eq!(wire.len(), frame::HEADER_LEN + 8);
    let last_stream = u32::from_be_bytes(
        wire[frame::HEADER_LEN..frame::HEADER_LEN + 4]
            .try_into()
            .unwrap(),
    );
    let err_code = u32::from_be_bytes(
        wire[frame::HEADER_LEN + 4..frame::HEADER_LEN + 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(last_stream, 9);
    assert_eq!(err_code, ErrorCode::EnhanceYourCalm.to_u32());
}

#[test]
fn inline_small_body_matches_shared_frames_debits_window_and_falls_back_cleanly() {
    use std::io::IoSlice;

    let make_req = |client: &mut Client, sid: u32, path: &'static str| -> Vec<u8> {
        let blk = client.block(&get_fields(path));
        let mut wire = Vec::new();
        frame::write_header(
            &mut wire,
            blk.len(),
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            sid,
        );
        wire.extend_from_slice(&blk);
        wire
    };

    let drain_all = |conn: &mut Connection| -> Vec<u8> {
        let mut out = Vec::new();
        while !conn.output_slice().is_empty() {
            let n = conn.output_slice().len();
            out.extend_from_slice(conn.output_slice());
            conn.advance_output(n);
        }
        out
    };

    // Part 1: Bit identical HEADERS + DATA(END_STREAM) frames, single iovec
    // contiguous inline output, and identical send_window debit for <= 4 KiB
    // bodies across both preencoded and indexed plan fast paths.
    let mut pre_hdr = Vec::new();
    crate::hpack::encode_stateless_status(200, &mut pre_hdr);
    crate::hpack::encode_stateless_field(
        b"content-type",
        b"text/plain; charset=utf-8",
        false,
        &mut pre_hdr,
    );

    for body_len in [1usize, 735, 4096] {
        let payload: Vec<u8> = (0..body_len).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let shared: Arc<[u8]> = Arc::from(payload.as_slice());

        // (a) FastH2Responder::send_preencoded_inline vs send_preencoded
        let mut c_inline = Client::new();
        let mut c_shared = Client::new();
        c_inline.output();
        c_shared.output();

        let req_in = make_req(&mut c_inline, 1, "/small-pre");
        let req_sh = make_req(&mut c_shared, 1, "/small-pre");
        let mut in_ok = false;
        let mut sh_ok = false;
        c_inline
            .conn
            .recv_with_fast_path(&req_in, c_inline.now, |_req, resp| {
                in_ok = resp.send_preencoded_inline(&[&pre_hdr], &payload);
            });
        c_shared
            .conn
            .recv_with_fast_path(&req_sh, c_shared.now, |_req, resp| {
                sh_ok = resp.send_preencoded(&[&pre_hdr], Some(Arc::clone(&shared)));
            });
        assert!(in_ok && sh_ok);
        assert_eq!(c_inline.conn.send_window, c_shared.conn.send_window);
        assert_eq!(
            c_inline.conn.send_window,
            i64::from(DEFAULT_WINDOW) - body_len as i64
        );
        assert_eq!(
            c_inline.conn.take_direct_drained(),
            c_shared.conn.take_direct_drained()
        );

        {
            let mut iov = [IoSlice::new(&[]); 8];
            let (in_slices, in_bytes) =
                c_inline.conn.fill_output_slices_capped(&mut iov, 64 * 1024);
            assert_eq!(
                in_slices, 1,
                "inline small body ({body_len} B) must emit one single contiguous iovec"
            );
            assert_eq!(in_bytes, c_inline.conn.pending_output_len());
        }
        {
            let mut iov = [IoSlice::new(&[]); 8];
            let (sh_slices, _) = c_shared.conn.fill_output_slices_capped(&mut iov, 64 * 1024);
            assert!(
                sh_slices >= 2,
                "shared small body ({body_len} B) splits across inline header + shared body segments"
            );
        }

        let wire_in = drain_all(&mut c_inline.conn);
        let wire_sh = drain_all(&mut c_shared.conn);
        assert_eq!(
            wire_in, wire_sh,
            "preencoded inline ({body_len} B) must be bit identical to shared zero copy path"
        );

        // (b) FastH2Responder::send_indexed_plan_inline vs send_indexed_plan_shared
        let mut p_inline = Client::new();
        let mut p_shared = Client::new();
        p_inline.output();
        p_shared.output();

        let fields = [(&b"content-type"[..], &b"application/javascript"[..])];
        let mut plan_in = None;
        let mut plan_sh = None;
        for (cli, slot) in [(&mut p_inline, &mut plan_in), (&mut p_shared, &mut plan_sh)] {
            for sid in [1u32, 3, 5, 7, 9] {
                let w = make_req(cli, sid, "/warm");
                cli.conn.recv_with_fast_path(&w, cli.now, |_req, resp| {
                    assert!(resp.send_dynamic_shared_with_date_hint(
                        200,
                        fields.into_iter(),
                        Some(1_760_000_000),
                        AdmissionHint::StableRepresentation,
                        None,
                        slot,
                    ));
                });
                drain_all(&mut cli.conn);
            }
        }
        let plan_in = plan_in.expect("warm indexed plan");
        let plan_sh = plan_sh.expect("warm indexed plan");

        let w_in = make_req(&mut p_inline, 11, "/plan-small");
        let w_sh = make_req(&mut p_shared, 11, "/plan-small");
        let mut p_in_ok = false;
        let mut p_sh_ok = false;
        p_inline
            .conn
            .recv_with_fast_path(&w_in, p_inline.now, |_req, resp| {
                p_in_ok = resp.send_indexed_plan_inline(&plan_in, Some(&payload));
            });
        p_shared
            .conn
            .recv_with_fast_path(&w_sh, p_shared.now, |_req, resp| {
                p_sh_ok = resp.send_indexed_plan_shared(&plan_sh, Some(Arc::clone(&shared)));
            });
        assert!(p_in_ok && p_sh_ok);
        assert_eq!(p_inline.conn.send_window, p_shared.conn.send_window);
        assert_eq!(
            p_inline.conn.send_window,
            i64::from(DEFAULT_WINDOW) - body_len as i64
        );

        {
            let mut iov = [IoSlice::new(&[]); 8];
            let (p_slices, p_bytes) = p_inline.conn.fill_output_slices_capped(&mut iov, 64 * 1024);
            assert_eq!(
                p_slices, 1,
                "indexed plan inline ({body_len} B) must emit one single contiguous iovec"
            );
            assert_eq!(p_bytes, p_inline.conn.pending_output_len());
        }
        assert_eq!(
            drain_all(&mut p_inline.conn),
            drain_all(&mut p_shared.conn),
            "indexed plan inline ({body_len} B) must be bit identical to shared zero copy path"
        );

        // (c) Connection::send_preencoded_inline vs send_preencoded_response + queue_data_shared
        let mut m_inline = Client::new();
        let mut m_shared = Client::new();
        m_inline.output();
        m_shared.output();
        m_inline.get(1);
        m_shared.get(1);
        m_inline.events();
        m_shared.events();

        assert_eq!(
            m_inline
                .conn
                .send_preencoded_inline(1, &[&pre_hdr], &payload, false),
            Ok(Some(body_len))
        );
        assert!(
            m_shared
                .conn
                .send_preencoded_response(1, &[&pre_hdr], false)
        );
        assert!(m_shared.conn.queue_data_shared(1, Arc::clone(&shared), 0));
        assert!(m_shared.conn.queue_end(1, std::iter::empty()));
        m_shared.conn.flush();
        assert_eq!(m_inline.conn.send_window, m_shared.conn.send_window);
        {
            let mut iov = [IoSlice::new(&[]); 8];
            let (m_slices, m_bytes) = m_inline.conn.fill_output_slices_capped(&mut iov, 64 * 1024);
            assert_eq!(m_slices, 1);
            assert_eq!(m_bytes, m_inline.conn.pending_output_len());
        }
        assert_eq!(drain_all(&mut m_inline.conn), drain_all(&mut m_shared.conn));
    }

    // Part 2: Exhaust connection send_window down to 4095 B (1 B shy of 4096 B),
    // verify inline returns false with zero output mutation and falls back
    // cleanly to shared Arc<[u8]> delivery across WINDOW_UPDATE.
    let body_4k: Vec<u8> = (0..4096usize).map(|i| ((i * 13 + 3) % 251) as u8).collect();
    let shared_4k: Arc<[u8]> = Arc::from(body_4k.as_slice());
    let mut cli = Client::new();
    cli.output();

    let fields = [(&b"content-type"[..], &b"application/octet-stream"[..])];
    let mut plan = None;
    for sid in [1u32, 3, 5, 7, 9] {
        let w = make_req(&mut cli, sid, "/warm-win");
        cli.conn.recv_with_fast_path(&w, cli.now, |_req, resp| {
            assert!(resp.send_dynamic_shared_with_date_hint(
                200,
                fields.into_iter(),
                Some(1_760_000_000),
                AdmissionHint::StableRepresentation,
                None,
                &mut plan,
            ));
        });
        drain_all(&mut cli.conn);
    }
    let plan = plan.expect("indexed plan");

    // Fifteen 4096 B inline responses consume 61,440 B of the 65,535 B window,
    // leaving 4095 B (< 4096 B).
    for i in 0..15u32 {
        let sid = 11 + i * 2;
        let w = make_req(&mut cli, sid, "/drain-win");
        let mut ok = false;
        cli.conn.recv_with_fast_path(&w, cli.now, |_req, resp| {
            ok = resp.send_indexed_plan_inline(&plan, Some(&body_4k));
        });
        assert!(ok, "request {i} must fit inline");
        drain_all(&mut cli.conn);
    }
    assert_eq!(cli.conn.send_window, 4095);

    // Stream 41 needs 4096 B while only 4095 B remains: inline MUST decline
    // with zero bytes written, and shared fallback MUST queue and complete once
    // 1 byte of WINDOW_UPDATE arrives.
    let w41 = make_req(&mut cli, 41, "/fallback-conn-win");
    let mut inline_tried = false;
    let mut shared_fallback = false;
    cli.conn.recv_with_fast_path(&w41, cli.now, |_req, resp| {
        assert!(!resp.send_indexed_plan_inline(&plan, Some(&body_4k)));
        inline_tried = true;
        shared_fallback = resp.send_indexed_plan_shared(&plan, Some(Arc::clone(&shared_4k)));
    });
    assert!(inline_tried && shared_fallback);
    assert_eq!(cli.conn.send_window, 4095);

    cli.conn.flush_batched();
    let mut s41_wire = drain_all(&mut cli.conn);
    assert_eq!(cli.conn.send_window, 0);
    assert!(cli.conn.has_pending_output());

    cli.frame(frame::WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes());
    cli.conn.flush_batched();
    s41_wire.extend_from_slice(&drain_all(&mut cli.conn));
    assert!(!cli.conn.has_pending_output());

    let mut s41_body = Vec::new();
    let mut s41_end = false;
    let mut rest = s41_wire.as_slice();
    while rest.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        if hdr.kind == frame::DATA && hdr.stream == 41 {
            s41_body.extend_from_slice(&rest[HEADER_LEN..end]);
            s41_end |= hdr.has(frame::END_STREAM);
        }
        rest = &rest[end..];
    }
    assert!(rest.is_empty());
    assert!(s41_end);
    assert_eq!(s41_body, body_4k);

    // Part 3: Stream initial window < body.len() (2048 < 4096) with ample
    // connection window: inline declines cleanly and shared fallback completes
    // after stream WINDOW_UPDATE.
    let mut cli2 = Client::new();
    cli2.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0x08, 0x00]); // INITIAL_WINDOW_SIZE = 2048
    cli2.output();
    let w1 = make_req(&mut cli2, 1, "/fallback-stream-win");
    let mut fell_back = false;
    cli2.conn.recv_with_fast_path(&w1, cli2.now, |_req, resp| {
        assert!(!resp.send_preencoded_inline(&[&pre_hdr], &body_4k));
        fell_back = resp.send_preencoded(&[&pre_hdr], Some(Arc::clone(&shared_4k)));
    });
    assert!(fell_back);
    cli2.conn.flush_batched();
    let mut s1_wire = drain_all(&mut cli2.conn);
    assert!(cli2.conn.has_pending_output());
    cli2.frame(frame::WINDOW_UPDATE, 0, 1, &2048u32.to_be_bytes());
    cli2.conn.flush_batched();
    s1_wire.extend_from_slice(&drain_all(&mut cli2.conn));
    assert!(!cli2.conn.has_pending_output());

    let mut s1_body = Vec::new();
    let mut s1_end = false;
    let mut rest2 = s1_wire.as_slice();
    while rest2.len() >= HEADER_LEN {
        let hdr = FrameHeader::parse(rest2[..HEADER_LEN].try_into().unwrap());
        let end = HEADER_LEN + hdr.length as usize;
        if hdr.kind == frame::DATA && hdr.stream == 1 {
            s1_body.extend_from_slice(&rest2[HEADER_LEN..end]);
            s1_end |= hdr.has(frame::END_STREAM);
        }
        rest2 = &rest2[end..];
    }
    assert!(rest2.is_empty());
    assert!(s1_end);
    assert_eq!(s1_body, body_4k);
}

#[test]
fn shared_data_run_matches_frame_by_frame_wire_bytes_and_single_arc_ownership() {
    use std::io::IoSlice;

    let max_frame = 16_384usize;
    let stream_id = 37u32;

    let reference_wire = |payload: &[u8], end_stream: bool| -> Vec<u8> {
        let mut expected = Vec::new();
        let mut pos = 0usize;
        while pos < payload.len() {
            let end = (pos + max_frame).min(payload.len());
            let is_last = end == payload.len();
            frame::data(
                &mut expected,
                stream_id,
                &payload[pos..end],
                end_stream && is_last,
            );
            pos = end;
        }
        expected
    };

    // Cover empty, sub-frame, exact max_frame multiples, and 67,294 B (5-frame vendor.js.br).
    let sizes = [
        0usize, 1, 7, 735, 16_383, 16_384, 16_385, 32_768, 49_152, 67_294,
    ];
    let step_schedules: &[&[usize]] = &[
        &[1],                                  // 1 B step: splits every single byte of every 9 B header!
        &[5],      // 5 B step: mid-9-byte header and cross-header boundary!
        &[13],     // 13 B step: header + 4 B payload in one advance!
        &[16_384], // 16 KiB step: TLS record boundary across 9 B DATA headers!
        &[9, 16_384, 4, 5, 7, 16_393, 65_536], // mixed exact and misaligned splits!
    ];

    for &size in &sizes {
        let raw: Vec<u8> = (0..size)
            .map(|i| ((i.wrapping_mul(41) + 17) % 251) as u8)
            .collect();
        let expected = reference_wire(&raw, true);

        // 1. Verify single Arc ownership and exact bit-for-bit output via
        // `fill_slices_capped` + `advance(n)` for every partial split schedule.
        for &schedule in step_schedules {
            let shared: Arc<[u8]> = Arc::from(raw.as_slice());
            let shared_base = shared.as_ptr() as usize;
            let shared_end = shared_base + shared.len();

            let mut q = OutputQueue::new();
            // Prefix an inline header so we test Inline -> SharedDataRun -> Inline transitions too.
            let prefix = b"PREF9";
            let suffix = b"SUFF7";
            q.inline_write(|b| b.extend_from_slice(prefix));
            q.push_shared_data_run(stream_id, Arc::clone(&shared), 0, size, max_frame, true);
            q.inline_write(|b| b.extend_from_slice(suffix));

            let mut full_expected =
                Vec::with_capacity(prefix.len() + expected.len() + suffix.len());
            full_expected.extend_from_slice(prefix);
            full_expected.extend_from_slice(&expected);
            full_expected.extend_from_slice(suffix);
            assert_eq!(q.pending_len(), full_expected.len());

            if size > 0 {
                // Single-owner check: caller's handle + ONE SharedDataRun owner == 2
                // regardless of whether the run spans 1 frame or 5 frames (67,294 B)!
                assert_eq!(
                    Arc::strong_count(&shared),
                    2,
                    "SharedDataRun must hold exactly 1 Arc clone for size={size}"
                );
                assert!(
                    q.inline_slice().is_none(),
                    "segmented SharedDataRun queue must return None from inline_slice"
                );
            } else {
                assert_eq!(Arc::strong_count(&shared), 1);
                assert_eq!(q.inline_slice(), Some(full_expected.as_slice()));
            }

            let mut collected = Vec::with_capacity(full_expected.len());
            let mut saw_zero_copy = false;
            let mut idx = 0usize;
            while q.pending_len() > 0 {
                let step = schedule[idx % schedule.len()];
                idx += 1;
                let before = q.pending_len();
                let mut iov = [IoSlice::new(&[]); 16];
                let (n, got) = q.fill_slices_capped(&mut iov, step);
                assert!(n > 0 && n <= iov.len());
                assert!(got > 0 && got <= step && got <= before);
                let mut sum = 0usize;
                for s in &iov[..n] {
                    assert!(!s.is_empty(), "SharedDataRun must never emit empty IoSlice");
                    let ptr = s.as_ptr() as usize;
                    if size > 0 && ptr >= shared_base && ptr + s.len() <= shared_end {
                        saw_zero_copy = true;
                    }
                    collected.extend_from_slice(s);
                    sum += s.len();
                }
                assert_eq!(sum, got);
                q.advance(got);
                assert_eq!(q.pending_len(), before - got);
            }
            assert_eq!(
                collected, full_expected,
                "wire mismatch for size={size} schedule={schedule:?}"
            );
            assert_eq!(
                Arc::strong_count(&shared),
                1,
                "Arc must drop as soon as SharedDataRun finishes"
            );
            if size > 0 {
                assert!(saw_zero_copy, "payload slices must point into Arc<[u8]>");
            }
        }

        // 2. Verify `front_slice()` + `advance()` and mid-header `linearize_mut()` parity.
        if size > 0 {
            let shared: Arc<[u8]> = Arc::from(raw.as_slice());
            let mut q = OutputQueue::new();
            q.push_shared_data_run(stream_id, Arc::clone(&shared), 0, size, max_frame, true);
            assert_eq!(Arc::strong_count(&shared), 2);
            // Advance 4 bytes (mid first 9-byte DATA header), then linearize!
            let mut got = Vec::new();
            let first = q.front_slice();
            assert_eq!(first.len(), HEADER_LEN);
            got.extend_from_slice(&first[..4]);
            q.advance(4);
            assert_eq!(q.front_slice().len(), HEADER_LEN - 4);
            got.extend_from_slice(q.linearize_mut());
            assert_eq!(
                got, expected,
                "mid-header linearize mismatch for size={size}"
            );
            assert_eq!(Arc::strong_count(&shared), 1);
        }
    }
}

#[test]
fn proactive_headers_intake_pause_and_frame_budget_and_helpers_preserve_hpack_and_fairness() {
    // 1. `buffered_input_has_complete_frame` boundary cases.
    assert!(!buffered_input_has_complete_frame(&[]));
    assert!(!buffered_input_has_complete_frame(&[0u8; 8]));
    let mut zero_len = Vec::new();
    frame::settings_ack(&mut zero_len);
    assert!(buffered_input_has_complete_frame(&zero_len));
    let mut ping_frame = Vec::new();
    frame::ping(&mut ping_frame, *b"12345678", false);
    assert!(!buffered_input_has_complete_frame(
        &ping_frame[..HEADER_LEN]
    ));
    assert!(!buffered_input_has_complete_frame(
        &ping_frame[..ping_frame.len() - 1]
    ));
    assert!(buffered_input_has_complete_frame(&ping_frame));
    ping_frame.push(0xaa);
    assert!(buffered_input_has_complete_frame(&ping_frame));
    let mut max_frame_buf = Vec::new();
    frame::write_header(&mut max_frame_buf, 16_384, frame::DATA, 0, 1);
    max_frame_buf.resize(HEADER_LEN + 16_383, 0);
    assert!(!buffered_input_has_complete_frame(&max_frame_buf));
    max_frame_buf.push(0);
    assert!(buffered_input_has_complete_frame(&max_frame_buf));

    // 2. `Connection::inline_output_slice()` across empty, pure-inline,
    //    segmented `SharedDataRun`, and return to pure-inline after drain.
    let mut cli = Client::new();
    let preface_slice = cli
        .conn
        .inline_output_slice()
        .expect("server preface is pure inline");
    assert_eq!(preface_slice, cli.conn.output_slice());
    cli.output();
    assert_eq!(cli.conn.inline_output_slice(), None);

    cli.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]); // 1 MiB stream window
    cli.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    cli.output();
    assert_eq!(cli.conn.inline_output_slice(), None);

    let shared_body: Arc<[u8]> = Arc::from(vec![b'S'; 32_768]);
    let req_block = cli.block(&get_fields("/shared-run"));
    let mut req_wire = Vec::new();
    frame::headers(&mut req_wire, 1, &req_block, true, 16_384);
    cli.conn
        .recv_with_fast_path(&req_wire, cli.now, |_req, resp| {
            assert!(resp.send_dynamic_shared(200, &[], Some(Arc::clone(&shared_body))));
        });
    assert_eq!(
        cli.conn.inline_output_slice(),
        None,
        "output with SharedDataRun must return None from inline_output_slice"
    );
    // Append a trailing control frame behind the SharedDataRun, drain past the
    // SharedDataRun, and verify inline_output_slice returns Some for the trailing inline frame!
    let before_ping = cli.conn.pending_output_len();
    cli.frame(frame::PING, 0, 0, b"inline!!");
    let after_ping = cli.conn.pending_output_len();
    assert_eq!(after_ping - before_ping, HEADER_LEN + 8);
    cli.conn.advance_output(before_ping);
    let tail_inline = cli
        .conn
        .inline_output_slice()
        .expect("after SharedDataRun drains, trailing inline PING ACK is contiguous");
    assert_eq!(tail_inline.len(), HEADER_LEN + 8);
    cli.conn.advance_output(tail_inline.len());
    assert_eq!(cli.conn.inline_output_slice(), None);

    // 3. Proactive `HEADERS` intake pause (`INTAKE_PAUSE_WATER = 192 KiB`):
    //    - Control frames (PING, WINDOW_UPDATE, SETTINGS) proceed without pausing.
    //    - HEADERS stops cleanly BEFORE 9 B header with ZERO HPACK table mutation.
    //    - Draining output below 192 KiB resumes cleanly and decodes the paused HEADERS.
    cli.conn
        .out
        .inline_write(|buf| buf.resize(INTAKE_PAUSE_WATER, 0x55));
    assert_eq!(cli.conn.pending_output_len(), INTAKE_PAUSE_WATER);
    assert!(cli.conn.wants_read());

    let mut mixed = Vec::new();
    frame::window_update(&mut mixed, 0, 4096);
    frame::ping(&mut mixed, *b"ctrlok01", false);
    let ctrl_len = mixed.len();
    // HEADERS with incremental indexing (`x-must-not-index: paused`) MUST NOT
    // mutate decoder dynamic table when paused!
    let mut hdr_block = Vec::new();
    hdr_block.extend_from_slice(&[0x82, 0x87, 0x84]);
    hdr_block.push(0x41);
    crate::hpack::encode_str(&mut hdr_block, 0, 7, b"pause.test");
    hdr_block.push(0x40);
    crate::hpack::encode_str(&mut hdr_block, 0, 7, b"x-must-not-index");
    crate::hpack::encode_str(&mut hdr_block, 0, 7, b"paused");
    frame::headers(&mut mixed, 3, &hdr_block, true, 16_384);

    let inserted_before = cli.conn.decoder.table().inserted();
    let send_window_before = cli.conn.send_window;
    let mut fast_called = false;
    let used = cli
        .conn
        .recv_with_fast_path(&mixed, cli.now, |_req, _resp| {
            fast_called = true;
        });
    assert_eq!(
        used, ctrl_len,
        "control frames must be consumed while HEADERS pauses at exact 9 B header boundary"
    );
    assert!(!fast_called);
    assert_eq!(cli.conn.send_window, send_window_before + 4096);
    assert_eq!(
        cli.conn.decoder.table().inserted(),
        inserted_before,
        "paused HEADERS must mutate zero HPACK dynamic table state"
    );
    assert!(buffered_input_has_complete_frame(&mixed[used..]));

    // Drain output below INTAKE_PAUSE_WATER and resume `&mixed[used..]` cleanly.
    cli.conn.advance_output(cli.conn.pending_output_len());
    let mut resumed_ok = false;
    let used2 = cli
        .conn
        .recv_with_fast_path(&mixed[used..], cli.now, |req, resp| {
            assert_eq!(req.authority, b"pause.test");
            resumed_ok = resp.send_dynamic_headers(200, &[], Some(b"ok"));
        });
    assert_eq!(used2, mixed.len() - used);
    assert!(resumed_ok);
    assert_eq!(cli.conn.decoder.table().inserted(), inserted_before + 2);
    cli.output();

    // 4. Bounded frame budget (`H2_TURN_FRAME_BUDGET = 128`):
    //    - 200 small HEADERS frames in one buffer decode exactly 128 on turn 1
    //      and the remaining 72 on turn 2 with zero lost frames.
    //    - A `HEADERS` + `CONTINUATION` pair starting at frame #128 is NOT
    //      split mid-block!
    let mut budget_cli = Client::new();
    budget_cli.output();
    let mut batch = Vec::new();
    for i in 0..200u32 {
        let sid = 1 + i * 2;
        let blk = budget_cli.block(&get_fields("/fair"));
        if i == (H2_TURN_FRAME_BUDGET as u32 - 1) {
            // Frame #128 (0-based 127): split across HEADERS + CONTINUATION!
            let mid = blk.len() / 2;
            frame::write_header(&mut batch, mid, frame::HEADERS, frame::END_STREAM, sid);
            batch.extend_from_slice(&blk[..mid]);
            frame::write_header(
                &mut batch,
                blk.len() - mid,
                frame::CONTINUATION,
                frame::END_HEADERS,
                sid,
            );
            batch.extend_from_slice(&blk[mid..]);
        } else {
            frame::headers(&mut batch, sid, &blk, true, 16_384);
        }
    }

    let mut turn1_reqs = 0usize;
    let u1 = budget_cli
        .conn
        .recv_with_fast_path(&batch, budget_cli.now, |_req, resp| {
            assert!(resp.send_dynamic_headers(200, &[], Some(b"1")));
            turn1_reqs += 1;
        });
    assert!(
        u1 < batch.len(),
        "frame budget must return before consuming all 200 requests"
    );
    assert_eq!(
        turn1_reqs, H2_TURN_FRAME_BUDGET,
        "turn 1 must finish the HEADERS+CONTINUATION pair at frame 128 without splitting it"
    );
    assert!(
        !budget_cli.conn.has_incomplete_headers(),
        "frame budget must never leave an incomplete CONTINUATION open"
    );
    assert!(buffered_input_has_complete_frame(&batch[u1..]));
    budget_cli.output();

    let mut turn2_reqs = 0usize;
    let u2 = budget_cli
        .conn
        .recv_with_fast_path(&batch[u1..], budget_cli.now, |_req, resp| {
            assert!(resp.send_dynamic_headers(200, &[], Some(b"1")));
            turn2_reqs += 1;
        });
    assert_eq!(u1 + u2, batch.len());
    assert_eq!(turn2_reqs, 200 - H2_TURN_FRAME_BUDGET);
    assert!(budget_cli.conn.failure().is_none());

    // 5. `buffered_input_has_complete_frame` returns true immediately for a
    //    9 byte oversized frame header (`frame_len > MIN_FRAME_SIZE`) so
    //    drivers do not delay `FRAME_SIZE_ERROR` rejection waiting for body bytes.
    let mut oversized_hdr = Vec::new();
    frame::write_header(
        &mut oversized_hdr,
        (MIN_FRAME_SIZE + 1) as usize,
        frame::DATA,
        0,
        1,
    );
    assert_eq!(oversized_hdr.len(), HEADER_LEN);
    assert!(
        buffered_input_has_complete_frame(&oversized_hdr),
        "oversized 9 byte header must trigger immediate FRAME_SIZE_ERROR dispatch"
    );
    assert!(!buffered_input_has_complete_frame(
        &oversized_hdr[..HEADER_LEN - 1]
    ));
    let mut partial_valid_hdr = Vec::new();
    frame::write_header(&mut partial_valid_hdr, 16, frame::DATA, 0, 1);
    assert!(!buffered_input_has_complete_frame(&partial_valid_hdr));
}

#[test]
fn tdg_groups_100_fast_requests_conserves_bytes_and_preserves_single_window_debit() {
    assert_eq!(
        std::mem::size_of::<Option<Box<TerminalRun>>>(),
        std::mem::size_of::<usize>(),
        "idle Option<Box<TerminalRun>> must stay pointer sized (8 B on 64-bit)"
    );
    assert_eq!(TERMINAL_RUN_MAX_BYTES, 2048);
    assert_eq!(TERMINAL_RUN_MAX_FRAMES, 128);
    assert_eq!(TERMINAL_BODY_MAX, 256);

    let parse_wire = |wire: &[u8]| -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut rest = wire;
        while rest.len() >= HEADER_LEN {
            let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
            let end = HEADER_LEN + hdr.length as usize;
            out.push((
                hdr.kind,
                hdr.flags,
                hdr.stream,
                rest[HEADER_LEN..end].to_vec(),
            ));
            rest = &rest[end..];
        }
        assert!(rest.is_empty(), "leftover trailing wire bytes");
        out
    };

    // Test all three TDG wired fast-path entry points:
    // (0) send_indexed_plan_inline, (1) send_preencoded_inline,
    // (2) send_dynamic_headers_with_date_plan.
    for mode in 0u8..3 {
        let mut cli = Client::new();
        let mut grouped_cli = Client::new();
        // Give ample connection window so 100 responses commit cleanly.
        let mut wu = Vec::new();
        frame::window_update(&mut wu, 0, 1 << 20);
        cli.conn.recv(&wu, cli.now);
        grouped_cli.conn.recv(&wu, grouped_cli.now);
        cli.output();
        grouped_cli.output();

        // Warm HPACK dynamic table on both connections (date + content-type)
        // for mode 0 (indexed plan) and mode 2 (dynamic with date).
        let date_epoch = Some(1_700_000_000i64);
        let dyn_fields: &[(&[u8], &[u8])] = &[(&b"content-type"[..], &b"text/plain"[..])];

        let mut plan_plain: Option<IndexedFieldPlan> = None;
        let mut plan_grouped: Option<IndexedFieldPlan> = None;
        let pre_hdr: Vec<u8> = {
            let mut enc = Encoder::new();
            let mut b = Vec::new();
            enc.encode(
                [
                    (&b":status"[..], &b"200"[..]),
                    (&b"content-type"[..], &b"text/plain"[..]),
                ]
                .into_iter(),
                &mut b,
            );
            b
        };
        if mode == 0 || mode == 2 {
            // Four warmups so volatile HPACK entries pass VOLATILE_ADMIT_THRESHOLD
            // and the 4th response hits all-indexed (`plan = Some(...)`).
            for sid in [1u32, 3, 5, 7] {
                let mut r = Vec::new();
                let b = cli.block(&get_fields("/baseline2?a=1&b=1"));
                frame::headers(&mut r, sid, &b, true, 16_384);
                cli.conn.recv_with_fast_path(&r, cli.now, |_req, resp| {
                    assert!(resp.send_dynamic_headers_with_date_plan(
                        200,
                        dyn_fields.iter().copied(),
                        date_epoch,
                        Some(b"2"),
                        &mut plan_plain,
                    ));
                });
                grouped_cli
                    .conn
                    .recv_with_fast_path(&r, grouped_cli.now, |_req, resp| {
                        assert!(resp.send_dynamic_headers_with_date_plan(
                            200,
                            dyn_fields.iter().copied(),
                            date_epoch,
                            Some(b"2"),
                            &mut plan_grouped,
                        ));
                    });
                cli.output();
                grouped_cli.output();
            }
            if mode == 0 {
                assert!(plan_plain.is_some());
                assert!(plan_grouped.is_some());
            }
        }

        // Build exact 100-request batch starting at stream 9.
        let mut batch = Vec::new();
        for i in 0..100u32 {
            let sid = 9 + i * 2;
            let b = cli.block(&get_fields("/baseline2?a=1&b=1"));
            frame::headers(&mut batch, sid, &b, true, 16_384);
        }

        // Unattached baseline (interleaved H1,D1,...,H100,D100).
        let win_before_plain = cli.conn.send_window;
        let _ = cli.conn.take_direct_drained();
        let used_plain = cli
            .conn
            .recv_with_fast_path(&batch, cli.now, |_req, resp| match mode {
                0 => {
                    assert!(resp.send_indexed_plan_inline(plan_plain.as_ref().unwrap(), Some(b"2")))
                }
                1 => assert!(resp.send_preencoded_inline(&[&pre_hdr], b"2")),
                _ => {
                    let mut p = None;
                    assert!(resp.send_dynamic_headers_with_date_plan(
                        200,
                        dyn_fields.iter().copied(),
                        date_epoch,
                        Some(b"2"),
                        &mut p,
                    ));
                }
            });
        assert_eq!(used_plain, batch.len());
        let plain_wire = cli.conn.output().clone();
        cli.conn.advance_output(plain_wire.len());

        // Attached TDG scratch (grouped H1..H100, D1..D100).
        assert!(
            grouped_cli
                .conn
                .attach_terminal_scratch(Box::new(TerminalRun::new()))
                .is_none()
        );
        let win_before_grouped = grouped_cli.conn.send_window;
        let _ = grouped_cli.conn.take_direct_drained();
        let used_grouped = grouped_cli.conn.recv_with_fast_path(
            &batch,
            grouped_cli.now,
            |_req, resp| match mode {
                0 => assert!(
                    resp.send_indexed_plan_inline(plan_grouped.as_ref().unwrap(), Some(b"2"))
                ),
                1 => assert!(resp.send_preencoded_inline(&[&pre_hdr], b"2")),
                _ => {
                    let mut p = None;
                    assert!(resp.send_dynamic_headers_with_date_plan(
                        200,
                        dyn_fields.iter().copied(),
                        date_epoch,
                        Some(b"2"),
                        &mut p,
                    ));
                }
            },
        );
        assert_eq!(used_grouped, batch.len());

        // Before seal: terminal holds all 100 DATA frames (`100 * (9 + 1) = 1000 B`),
        // `pending_output_len()` equals exact total logical bytes, `inline_output_slice()`
        // returns `None` while unsealed, and `send_window` was debited ONCE right at commit.
        assert_eq!(
            grouped_cli.conn.terminal_pending_len(),
            100 * (HEADER_LEN + 1)
        );
        assert_eq!(
            grouped_cli.conn.pending_output_len(),
            plain_wire.len(),
            "mode={mode}: pending_output_len must equal exact logical wire bytes before seal"
        );
        assert!(
            grouped_cli.conn.inline_output_slice().is_none(),
            "mode={mode}: inline_output_slice must return None while terminal run is unsealed"
        );
        assert_eq!(
            grouped_cli.conn.send_window,
            win_before_grouped - 100,
            "mode={mode}: send_window must be debited immediately on commit"
        );
        assert_eq!(grouped_cli.conn.send_window, cli.conn.send_window);
        assert_eq!(win_before_plain - cli.conn.send_window, 100);
        assert_eq!(grouped_cli.conn.take_direct_drained(), 100);

        // Detach MUST seal first and return an empty reusable scratch WITHOUT re-debiting send_window!
        let scratch = grouped_cli
            .conn
            .detach_terminal_scratch()
            .expect("attached scratch returned");
        assert!(scratch.is_empty());
        assert_eq!(scratch.frames(), 0);
        assert_eq!(grouped_cli.conn.terminal_pending_len(), 0);
        assert_eq!(
            grouped_cli.conn.send_window,
            win_before_grouped - 100,
            "mode={mode}: sealing/detaching must NEVER double debit send_window"
        );
        assert_eq!(
            grouped_cli.conn.take_direct_drained(),
            0,
            "mode={mode}: sealing/detaching must NEVER double count direct_drained"
        );
        assert_eq!(
            grouped_cli.conn.inline_output_slice().map(<[u8]>::len),
            Some(plain_wire.len()),
            "mode={mode}: sealed output must be one contiguous inline slice with exact byte conservation"
        );

        let grouped_wire = grouped_cli.conn.inline_output_slice().unwrap().to_vec();
        grouped_cli.conn.advance_output(grouped_wire.len());
        assert_eq!(grouped_cli.conn.pending_output_len(), 0);

        // Exact wire byte conservation (mode 0 & 2 = 22.00 B/req = 2200 B).
        assert_eq!(grouped_wire.len(), plain_wire.len());
        if mode == 0 || mode == 2 {
            assert_eq!(grouped_wire.len(), 100 * 22);
        }

        // Exact grouped order: H(9), H(11), ..., H(207), D(9), D(11), ..., D(207).
        let frames = parse_wire(&grouped_wire);
        assert_eq!(frames.len(), 200);
        for i in 0..100usize {
            let sid = 9 + (i as u32) * 2;
            assert_eq!(frames[i].0, frame::HEADERS);
            assert_eq!(frames[i].1, frame::END_HEADERS);
            assert_eq!(frames[i].2, sid);

            assert_eq!(frames[100 + i].0, frame::DATA);
            assert_eq!(frames[100 + i].1, frame::END_STREAM);
            assert_eq!(frames[100 + i].2, sid);
            assert_eq!(frames[100 + i].3, b"2");
        }
    }
}

#[test]
fn tdg_seals_at_every_protocol_barrier_and_capacity_bound() {
    let parse_kinds = |wire: &[u8]| -> Vec<(u8, u8, u32, usize)> {
        let mut out = Vec::new();
        let mut rest = wire;
        while rest.len() >= HEADER_LEN {
            let hdr = FrameHeader::parse(rest[..HEADER_LEN].try_into().unwrap());
            let end = HEADER_LEN + hdr.length as usize;
            out.push((hdr.kind, hdr.flags, hdr.stream, hdr.length as usize));
            rest = &rest[end..];
        }
        assert!(rest.is_empty());
        out
    };

    let pre_hdr: Vec<u8> = {
        let mut enc = Encoder::new();
        let mut b = Vec::new();
        enc.encode([(&b":status"[..], &b"200"[..])].into_iter(), &mut b);
        b
    };

    // 1. Barriers: PING, SETTINGS, WINDOW_UPDATE, RST_STREAM, GOAWAY, HEAD, large DATA (>256 B).
    let mut cli = Client::new();
    let mut wu = Vec::new();
    frame::window_update(&mut wu, 0, 1 << 20);
    cli.conn.recv(&wu, cli.now);
    cli.output();
    cli.conn
        .attach_terminal_scratch(Box::new(TerminalRun::new()));

    let mut wire_in = Vec::new();
    fn push_get(cli: &mut Client, buf: &mut Vec<u8>, sid: u32, path: &'static str) {
        let b = cli.block(&get_fields(path));
        frame::headers(buf, sid, &b, true, 16_384);
    }
    fn push_head(cli: &mut Client, buf: &mut Vec<u8>, sid: u32, path: &'static str) {
        let b = cli.block(&[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ]);
        frame::headers(buf, sid, &b, true, 16_384);
    }

    // Group 1: streams 1, 3 -> PING barrier
    push_get(&mut cli, &mut wire_in, 1, "/small");
    push_get(&mut cli, &mut wire_in, 3, "/small");
    frame::ping(&mut wire_in, *b"12345678", false);
    // Group 2: streams 5, 7 -> SETTINGS barrier
    push_get(&mut cli, &mut wire_in, 5, "/small");
    push_get(&mut cli, &mut wire_in, 7, "/small");
    frame::settings(&mut wire_in, &[(setting::MAX_FRAME_SIZE, 16_384)]);
    // Group 3: streams 9, 11 -> WINDOW_UPDATE barrier
    push_get(&mut cli, &mut wire_in, 9, "/small");
    push_get(&mut cli, &mut wire_in, 11, "/small");
    frame::window_update(&mut wire_in, 0, 64);
    // Group 4: streams 13, 15 -> RST_STREAM barrier (on already-closed stream 13)
    push_get(&mut cli, &mut wire_in, 13, "/small");
    push_get(&mut cli, &mut wire_in, 15, "/small");
    frame::rst_stream(&mut wire_in, 13, ErrorCode::Cancel);
    // Group 5: streams 17, 19 -> HEAD barrier (stream 21)
    push_get(&mut cli, &mut wire_in, 17, "/small");
    push_get(&mut cli, &mut wire_in, 19, "/small");
    push_head(&mut cli, &mut wire_in, 21, "/head");
    // Group 6: streams 23, 25 -> large DATA (257 B > TERMINAL_BODY_MAX) barrier (stream 27)
    push_get(&mut cli, &mut wire_in, 23, "/small");
    push_get(&mut cli, &mut wire_in, 25, "/small");
    push_get(&mut cli, &mut wire_in, 27, "/large257");
    // Group 7: stream 29 -> GOAWAY barrier
    push_get(&mut cli, &mut wire_in, 29, "/small");
    frame::goaway(&mut wire_in, 29, ErrorCode::NoError);

    let big_257 = vec![b'X'; TERMINAL_BODY_MAX + 1];
    let exact_256 = vec![b'Y'; TERMINAL_BODY_MAX];
    let used = cli
        .conn
        .recv_with_fast_path(&wire_in, cli.now, |req, resp| {
            if req.path == b"/large257" {
                assert!(resp.send_preencoded_inline(&[&pre_hdr], &big_257));
            } else {
                assert!(resp.send_preencoded_inline(&[&pre_hdr], b"ok"));
            }
        });
    assert_eq!(used, wire_in.len());
    // Trailing GOAWAY already sealed group 7!
    assert_eq!(cli.conn.terminal_pending_len(), 0);
    let scratch = cli.conn.detach_terminal_scratch().unwrap();
    assert!(scratch.is_empty());

    let out_bytes = cli.conn.inline_output_slice().unwrap().to_vec();
    cli.conn.advance_output(out_bytes.len());
    let kinds = parse_kinds(&out_bytes);
    assert_eq!(
        kinds,
        vec![
            // Group 1 sealed before PING ACK
            (frame::HEADERS, frame::END_HEADERS, 1, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 3, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 1, 2),
            (frame::DATA, frame::END_STREAM, 3, 2),
            (frame::PING, frame::ACK, 0, 8),
            // Group 2 sealed before SETTINGS ACK
            (frame::HEADERS, frame::END_HEADERS, 5, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 7, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 5, 2),
            (frame::DATA, frame::END_STREAM, 7, 2),
            (frame::SETTINGS, frame::ACK, 0, 0),
            // Group 3 sealed before WINDOW_UPDATE
            (frame::HEADERS, frame::END_HEADERS, 9, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 11, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 9, 2),
            (frame::DATA, frame::END_STREAM, 11, 2),
            // Group 4 sealed before RST_STREAM
            (frame::HEADERS, frame::END_HEADERS, 13, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 15, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 13, 2),
            (frame::DATA, frame::END_STREAM, 15, 2),
            // Group 5 sealed before HEAD END_STREAM
            (frame::HEADERS, frame::END_HEADERS, 17, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 19, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 17, 2),
            (frame::DATA, frame::END_STREAM, 19, 2),
            (
                frame::HEADERS,
                frame::END_HEADERS | frame::END_STREAM,
                21,
                pre_hdr.len()
            ),
            // Group 6 sealed before large 257 B response
            (frame::HEADERS, frame::END_HEADERS, 23, pre_hdr.len()),
            (frame::HEADERS, frame::END_HEADERS, 25, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 23, 2),
            (frame::DATA, frame::END_STREAM, 25, 2),
            (frame::HEADERS, frame::END_HEADERS, 27, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 27, TERMINAL_BODY_MAX + 1),
            // Group 7 sealed by GOAWAY
            (frame::HEADERS, frame::END_HEADERS, 29, pre_hdr.len()),
            (frame::DATA, frame::END_STREAM, 29, 2),
        ]
    );

    // 2. Byte-cap auto-seal (`2048 B`): each 256 B body uses 9 + 256 = 265 B;
    //    floor(2048 / 265) = 7 responses fit per run (`1855 B`), and the 8th
    //    (`1855 + 265 = 2120 > 2048`) seals the first 7 and starts a new run!
    let mut cap_cli = Client::new();
    cap_cli.conn.recv(&wu, cap_cli.now);
    cap_cli.output();
    cap_cli
        .conn
        .attach_terminal_scratch(Box::new(TerminalRun::new()));
    let mut cap_in = Vec::new();
    for i in 0..8u32 {
        push_get(&mut cap_cli, &mut cap_in, 1 + i * 2, "/exact256");
    }
    cap_cli
        .conn
        .recv_with_fast_path(&cap_in, cap_cli.now, |_req, resp| {
            assert!(resp.send_preencoded_inline(&[&pre_hdr], &exact_256));
        });
    assert_eq!(cap_cli.conn.terminal_pending_len(), HEADER_LEN + 256);
    // Unsealed vectored read (`fill_output_slices_capped`) + `advance_output`
    // must conserve 100% of bytes (7 grouped + 1 staged = 16 frames).
    let expected_total = cap_cli.conn.pending_output_len();
    let mut drained_wire = Vec::new();
    let mut iov = [IoSlice::new(&[]); 8];
    let (cnt, tot) = cap_cli.conn.fill_output_slices_capped(&mut iov, usize::MAX);
    assert_eq!(
        cnt, 2,
        "unsealed pure-inline queue exposes [inline, terminal]"
    );
    assert_eq!(tot, expected_total);
    for s in &iov[..cnt] {
        drained_wire.extend_from_slice(s);
    }
    cap_cli.conn.advance_output(tot);
    assert_eq!(cap_cli.conn.pending_output_len(), 0);
    assert_eq!(cap_cli.conn.terminal_pending_len(), 0);
    let cap_kinds = parse_kinds(&drained_wire);
    assert_eq!(cap_kinds.len(), 16);
    // First 7 headers, then first 7 DATA, then 8th header, then 8th DATA!
    for i in 0..7usize {
        assert_eq!(cap_kinds[i].0, frame::HEADERS);
        assert_eq!(cap_kinds[i].2, 1 + (i as u32) * 2);
        assert_eq!(cap_kinds[7 + i].0, frame::DATA);
        assert_eq!(cap_kinds[7 + i].2, 1 + (i as u32) * 2);
        assert_eq!(cap_kinds[7 + i].3, 256);
    }
    assert_eq!(cap_kinds[14].0, frame::HEADERS);
    assert_eq!(cap_kinds[14].2, 15);
    assert_eq!(cap_kinds[15].0, frame::DATA);
    assert_eq!(cap_kinds[15].2, 15);
    assert_eq!(cap_kinds[15].3, 256);

    // 3. Frame-cap auto-seal (`128` frames): 128 small 1-byte responses fill
    //    `frames == 128` (`1280 B <= 2048 B`), and response #129 seals 1..128
    //    before starting a fresh run for #129.
    let mut frame_cli = Client::new();
    frame_cli.conn.recv(&wu, frame_cli.now);
    frame_cli.output();
    frame_cli
        .conn
        .attach_terminal_scratch(Box::new(TerminalRun::new()));
    for batch_idx in 0..2u32 {
        let mut reqs = Vec::new();
        let count = if batch_idx == 0 { 128 } else { 1 };
        for i in 0..count {
            let sid = 1 + (batch_idx * 128 + i) * 2;
            push_get(&mut frame_cli, &mut reqs, sid, "/tiny");
        }
        let u = frame_cli
            .conn
            .recv_with_fast_path(&reqs, frame_cli.now, |_req, resp| {
                assert!(resp.send_preencoded_inline(&[&pre_hdr], b"1"));
            });
        assert_eq!(u, reqs.len());
    }
    assert_eq!(frame_cli.conn.terminal_pending_len(), HEADER_LEN + 1);
    let scratch = frame_cli.conn.detach_terminal_scratch().unwrap();
    assert!(scratch.is_empty());
    let f_wire = frame_cli.conn.inline_output_slice().unwrap().to_vec();
    frame_cli.conn.advance_output(f_wire.len());
    let f_kinds = parse_kinds(&f_wire);
    assert_eq!(f_kinds.len(), 258);
    for i in 0..128usize {
        assert_eq!(f_kinds[i].0, frame::HEADERS);
        assert_eq!(f_kinds[128 + i].0, frame::DATA);
    }
    assert_eq!(f_kinds[256].0, frame::HEADERS);
    assert_eq!(f_kinds[256].2, 257);
    assert_eq!(f_kinds[257].0, frame::DATA);
    assert_eq!(f_kinds[257].2, 257);
}

#[test]
fn finish_oriented_80k_stream_burst_completes_67k_asset_in_one_visit_among_32_streams() {
    assert_eq!(MAX_STREAM_BURST, 80 * 1024);
    let mut cli = Client::new();
    cli.frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 16, 0, 0]); // 1 MiB stream window
    cli.frame(frame::WINDOW_UPDATE, 0, 0, &(4u32 << 20).to_be_bytes());
    cli.output();

    // Open 32 concurrent static-h2 style streams (`-m 32`), with stream 1 =
    // 67,294 B (`vendor.js.br`) and 31 sibling streams of 20 KiB each.
    let vendor: Arc<[u8]> = Arc::from(vec![b'V'; 67_294]);
    let sibling: Arc<[u8]> = Arc::from(vec![b'S'; 20 * 1024]);
    for i in 0..32u32 {
        let sid = 1 + i * 2;
        cli.get(sid);
    }
    cli.events();
    for i in 0..32u32 {
        let sid = 1 + i * 2;
        assert!(cli.conn.send_response(sid, 200, std::iter::empty(), false));
        let body = if sid == 1 {
            Arc::clone(&vendor)
        } else {
            Arc::clone(&sibling)
        };
        assert!(cli.conn.queue_data_shared(sid, body, 0));
        assert!(cli.conn.queue_end(sid, std::iter::empty()));
    }
    cli.output();

    // One flush_batched() visit must finish stream 1 completely (all 67,294 B
    // + END_STREAM across 5 consecutive DATA frames) BEFORE rotating to stream 3!
    cli.conn.flush_batched();
    let frames = cli.output();
    let data: Vec<(u32, usize, bool)> = frames
        .iter()
        .filter(|f| f.header.kind == frame::DATA)
        .map(|f| {
            (
                f.header.stream,
                f.payload.len(),
                f.header.has(frame::END_STREAM),
            )
        })
        .collect();
    assert_eq!(
        &data[..5],
        &[
            (1, 16_384, false),
            (1, 16_384, false),
            (1, 16_384, false),
            (1, 16_384, false),
            (1, 1_758, true),
        ],
        "67,294 B asset must complete in one single 80 KiB visit before rotating across 32 streams"
    );
    assert!(
        data[5..].iter().all(|&(sid, _, _)| sid != 1),
        "completed stream 1 must emit zero trailing frames"
    );
    assert!(
        data[5..].iter().any(|&(sid, _, end)| sid == 3 && end),
        "subsequent 20 KiB sibling streams also complete cleanly in the same flush pass"
    );
}

#[test]
fn recv_with_fast_path_capped_pauses_headers_at_custom_cap_without_stalling_control_frames() {
    let mut cli = Client::new();
    let body: Arc<[u8]> = Arc::from(vec![b'X'; 32 * 1024]);
    let mut head = Vec::new();
    let mut enc = Encoder::new();
    enc.encode(
        [(b":status".as_slice(), b"200".as_slice())].into_iter(),
        &mut head,
    );

    // Widen windows so all 6 requests can emit 32 KiB bodies inline into OutputQueue.
    let mut wire = Vec::new();
    frame::window_update(&mut wire, 0, 1024 * 1024);
    frame::settings(&mut wire, &[(setting::INITIAL_WINDOW_SIZE, 1024 * 1024)]);
    for i in 0..6u32 {
        let sid = 1 + i * 2;
        let mut block = Vec::new();
        cli.encoder.encode(
            [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":authority".as_slice(), b"example.com".as_slice()),
                (b":path".as_slice(), b"/asset".as_slice()),
            ]
            .into_iter(),
            &mut block,
        );
        frame::headers(&mut wire, sid, &block, true, 16_384);
    }

    // With a 64 KiB cap (< 192 KiB INTAKE_PAUSE_WATER), only 2 requests (64 KiB)
    // should decode before pausing cleanly at a HEADERS frame boundary.
    let now = Instant::now();
    let mut handled = 0usize;
    let used1 = cli
        .conn
        .recv_with_fast_path_capped(&wire, now, 64 * 1024, |_, resp| {
            if resp.send_preencoded(&[&head], Some(Arc::clone(&body))) {
                handled += 1;
            }
        });
    assert_eq!(
        handled, 2,
        "64 KiB cap must pause after 2 x 32 KiB responses"
    );
    assert!(
        used1 < wire.len(),
        "remaining HEADERS frames stay unconsumed"
    );
    assert!(cli.conn.pending_output_len() >= 64 * 1024);

    // Leading PING ahead of paused HEADERS still executes even while above cap.
    let mut ping_then_rest = Vec::new();
    frame::ping(&mut ping_then_rest, *b"12345678", false);
    ping_then_rest.extend_from_slice(&wire[used1..]);
    let used_ping =
        cli.conn
            .recv_with_fast_path_capped(&ping_then_rest, now, 64 * 1024, |_, resp| {
                if resp.send_preencoded(&[&head], Some(Arc::clone(&body))) {
                    handled += 1;
                }
            });
    assert_eq!(
        used_ping,
        HEADER_LEN + 8,
        "control frame must run ahead of paused HEADERS"
    );
    assert_eq!(handled, 2);

    // Drain output and verify the remaining 4 streams decode cleanly in order.
    let _ = cli.output();
    let mut rem = &wire[used1..];
    while !rem.is_empty() {
        let u = cli
            .conn
            .recv_with_fast_path_capped(rem, now, 64 * 1024, |_, resp| {
                if resp.send_preencoded(&[&head], Some(Arc::clone(&body))) {
                    handled += 1;
                }
            });
        assert!(u > 0);
        rem = &rem[u..];
        let _ = cli.output();
    }
    assert_eq!(handled, 6);
}

#[test]
fn recv_with_fast_path_capped_zero_clamps_to_one_and_preserves_continuation_across_cap() {
    let mut cli = Client::new();
    let mut head = Vec::new();
    let mut enc = Encoder::new();
    enc.encode(
        [(b":status".as_slice(), b"200".as_slice())].into_iter(),
        &mut head,
    );
    // Drain initial server SETTINGS so pending_output_len() == 0.
    let _ = cli.output();
    assert_eq!(cli.conn.pending_output_len(), 0);

    // 1. Passing cap == 0 clamps to 1 so fresh HEADERS still decode when output
    //    is empty (never livelocking on `0 >= 0`), then pauses on the second
    //    HEADERS once pending output >= 1.
    let mut two_reqs = Vec::new();
    for sid in [1u32, 3u32] {
        let mut block = Vec::new();
        cli.encoder.encode(
            [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":authority".as_slice(), b"example.com".as_slice()),
                (b":path".as_slice(), b"/zero-cap".as_slice()),
            ]
            .into_iter(),
            &mut block,
        );
        frame::headers(&mut two_reqs, sid, &block, true, 16_384);
    }

    let now = Instant::now();
    let mut handled = 0usize;
    let used = cli
        .conn
        .recv_with_fast_path_capped(&two_reqs, now, 0, |_, resp| {
            if resp.send_preencoded_inline(&[&head], b"ok") {
                handled += 1;
            }
        });
    assert_eq!(
        handled, 1,
        "cap == 0 must clamp to 1 and make forward progress"
    );
    assert!(used > 0 && used < two_reqs.len());
    let _ = cli.output();
    let used2 = cli
        .conn
        .recv_with_fast_path_capped(&two_reqs[used..], now, 0, |_, resp| {
            if resp.send_preencoded_inline(&[&head], b"ok") {
                handled += 1;
            }
        });
    assert_eq!(used + used2, two_reqs.len());
    assert_eq!(handled, 2);
    let _ = cli.output();

    // 2. A HEADERS + CONTINUATION sequence completes even when pending output
    //    already reached the intake cap before the CONTINUATION fragment
    //    arrives, while a subsequent fresh HEADERS frame pauses at the same cap.
    let mut slow_req = Vec::new();
    let mut slow_block = Vec::new();
    cli.encoder.encode(
        [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"example.com".as_slice()),
            (b":path".as_slice(), b"/slow-output-producer".as_slice()),
        ]
        .into_iter(),
        &mut slow_block,
    );
    frame::headers(&mut slow_req, 5, &slow_block, true, 16_384);
    let slow_used = cli
        .conn
        .recv_with_fast_path_capped(&slow_req, now, 16, |_, _| {});
    assert_eq!(slow_used, slow_req.len());
    assert!(matches!(
        cli.conn.poll_event(),
        Some(Event::Request { stream: 5, .. })
    ));
    assert_eq!(cli.conn.pending_output_len(), 0);

    let mut cont_block = Vec::new();
    cli.encoder.encode(
        [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"example.com".as_slice()),
            (b":path".as_slice(), b"/split-cont".as_slice()),
        ]
        .into_iter(),
        &mut cont_block,
    );
    let split = cont_block.len() / 2;
    let mut cont_wire = Vec::new();
    frame::write_header(&mut cont_wire, split, frame::HEADERS, frame::END_STREAM, 7);
    cont_wire.extend_from_slice(&cont_block[..split]);
    frame::write_header(
        &mut cont_wire,
        cont_block.len() - split,
        frame::CONTINUATION,
        frame::END_HEADERS,
        7,
    );
    cont_wire.extend_from_slice(&cont_block[split..]);

    let cap = 16usize;
    let mut cont_handled = 0usize;
    // Feed the incomplete HEADERS fragment while pending output is below cap,
    // then queue response output on stream 5 so pending_output_len() >= cap
    // BEFORE feeding the CONTINUATION fragment.
    let u1 = cli.conn.recv_with_fast_path_capped(
        &cont_wire[..HEADER_LEN + split],
        now,
        cap,
        |_, resp| {
            if resp.send_preencoded_inline(&[&head], b"ok") {
                cont_handled += 1;
            }
        },
    );
    assert_eq!(u1, HEADER_LEN + split);
    assert_eq!(cont_handled, 0);
    assert!(cli.conn.has_incomplete_headers());

    assert!(
        cli.conn
            .send_preencoded_inline(5, &[&head], b"queued-output-past-cap", false)
            .unwrap()
            .is_some()
    );
    assert!(
        cli.conn.pending_output_len() >= cap,
        "pending output ({}) must already reach cap ({cap}) before feeding CONTINUATION",
        cli.conn.pending_output_len()
    );

    let u2 = cli.conn.recv_with_fast_path_capped(
        &cont_wire[HEADER_LEN + split..],
        now,
        cap,
        |_, resp| {
            if resp.send_preencoded_inline(&[&head], b"ok") {
                cont_handled += 1;
            }
        },
    );
    assert_eq!(u2, cont_wire.len() - (HEADER_LEN + split));
    assert_eq!(cont_handled, 1);
    assert!(!cli.conn.has_incomplete_headers());

    // Confirm a fresh HEADERS frame on stream 9 genuinely pauses while pending
    // output remains at or above the same cap.
    let mut blocked_req = Vec::new();
    let mut blocked_block = Vec::new();
    cli.encoder.encode(
        [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"example.com".as_slice()),
            (b":path".as_slice(), b"/after-cont".as_slice()),
        ]
        .into_iter(),
        &mut blocked_block,
    );
    frame::headers(&mut blocked_req, 9, &blocked_block, true, 16_384);
    assert!(cli.conn.pending_output_len() >= cap);
    let u3 = cli
        .conn
        .recv_with_fast_path_capped(&blocked_req, now, cap, |_, resp| {
            if resp.send_preencoded_inline(&[&head], b"ok") {
                cont_handled += 1;
            }
        });
    assert_eq!(
        u3, 0,
        "fresh HEADERS must pause once pending output already reached cap"
    );
    assert_eq!(cont_handled, 1);
}

#[test]
fn double_attach_terminal_scratch_seals_and_returns_prior_scratch_without_byte_loss() {
    let mut cli = Client::new();
    let _ = cli.output();

    let mut head = Vec::new();
    let mut enc = Encoder::new();
    enc.encode(
        [(b":status".as_slice(), b"200".as_slice())].into_iter(),
        &mut head,
    );
    let mut wire = Vec::new();
    let mut block = Vec::new();
    cli.encoder.encode(
        [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":authority".as_slice(), b"example.com".as_slice()),
            (b":path".as_slice(), b"/tdg".as_slice()),
        ]
        .into_iter(),
        &mut block,
    );
    frame::headers(&mut wire, 1, &block, true, 16_384);

    assert!(
        cli.conn
            .attach_terminal_scratch(Box::new(TerminalRun::new()))
            .is_none()
    );
    let mut handled = 0usize;
    let used = cli.conn.recv_with_fast_path(&wire, cli.now, |_, resp| {
        if resp.send_preencoded_inline(&[&head], b"hello") {
            handled += 1;
        }
    });
    assert_eq!(used, wire.len());
    assert_eq!(handled, 1);
    assert!(cli.conn.terminal_pending_len() > 0);

    // Attaching a second TerminalRun must seal staged DATA into inline output
    // and return the prior empty scratch with zero byte loss.
    let prev = cli
        .conn
        .attach_terminal_scratch(Box::new(TerminalRun::new()))
        .expect("previous terminal scratch returned");
    assert!(prev.is_empty());
    assert_eq!(cli.conn.terminal_pending_len(), 0);
    let cur = cli
        .conn
        .detach_terminal_scratch()
        .expect("second terminal scratch returned");
    assert!(cur.is_empty());

    let frames = cli.output();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].header.kind, frame::HEADERS);
    assert_eq!(frames[1].header.kind, frame::DATA);
    assert_eq!(frames[1].payload, b"hello");
}

#[test]
fn junk_floods_emit_goaway_as_final_frame_with_no_trailing_acks_or_window_updates() {
    // 1. PING flood: GOAWAY(ENHANCE_YOUR_CALM) must be the very last frame.
    let mut ping_cli = Client::new();
    let _ = ping_cli.output();
    for _ in 0..2000 {
        ping_cli.frame(frame::PING, 0, 0, b"flooding");
        if ping_cli.conn.is_finished() {
            break;
        }
    }
    let ping_frames = ping_cli.output();
    let last_ping = ping_frames.last().expect("GOAWAY emitted");
    assert_eq!(last_ping.header.kind, frame::GOAWAY);
    assert_eq!(goaway_code(&ping_frames), Some(ErrorCode::EnhanceYourCalm));

    // 2. SETTINGS flood: GOAWAY(ENHANCE_YOUR_CALM) must not be followed by SETTINGS ACK.
    let mut settings_cli = Client::new();
    let _ = settings_cli.output();
    for _ in 0..2000 {
        settings_cli.frame(frame::SETTINGS, 0, 0, &[]);
        if settings_cli.conn.is_finished() {
            break;
        }
    }
    let settings_frames = settings_cli.output();
    let last_settings = settings_frames.last().expect("GOAWAY emitted");
    assert_eq!(last_settings.header.kind, frame::GOAWAY);
    assert_eq!(
        goaway_code(&settings_frames),
        Some(ErrorCode::EnhanceYourCalm)
    );

    // 3. Padded empty DATA flood crossing stream credit threshold on the exact
    //    junk exhausting frame must not emit a trailing stream WINDOW_UPDATE.
    //    Default `stream_window` is 256 KiB (threshold 65,536 B) and junk burst
    //    is 1,000: 998 x 65 B + 2 x 256 B = 65,382 B (< 65,536 B), so frame
    //    1,001 (+256 B -> 65,638 B >= 65,536 B) simultaneously exhausts junk
    //    and crosses the stream credit threshold.
    let mut data_cli = Client::new();
    let _ = data_cli.output();
    data_cli.request(
        1,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        false,
    );
    let _ = data_cli.output();
    let mut pad64 = vec![64u8];
    pad64.extend_from_slice(&[0u8; 64]);
    let mut pad255 = vec![255u8];
    pad255.extend_from_slice(&[0u8; 255]);
    for i in 0..1005 {
        let payload = if i < 998 { &pad64 } else { &pad255 };
        data_cli.frame(frame::DATA, frame::PADDED, 1, payload);
        if data_cli.conn.is_finished() {
            break;
        }
    }
    let data_frames = data_cli.output();
    let last_data = data_frames.last().expect("GOAWAY emitted");
    assert_eq!(last_data.header.kind, frame::GOAWAY);
    assert_eq!(goaway_code(&data_frames), Some(ErrorCode::EnhanceYourCalm));
}

#[test]
fn output_queue_compact_bounds_pipelined_static_h2_inline_memory() {
    assert_eq!(
        std::mem::size_of::<OutputQueue>(),
        88,
        "OutputQueue must not grow in struct size"
    );

    let bodies: [Arc<[u8]>; 4] = [735usize, 3899, 11_340, 16_384].map(|len| {
        let v: Vec<u8> = (0..len).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        Arc::from(v)
    });

    let mut q = OutputQueue::new();
    assert_eq!(q.inline.capacity(), INLINE_INITIAL_CAP);
    q.assert_invariants();

    let mut expected = Vec::new();
    let mut observed = Vec::new();
    let steps = [16_384usize, 777, 4096, 13, 16_393];
    let mut step_idx = 0usize;

    // Seed 8 in flight segmented responses first so `segments` never empties
    // and `inline_segments` stays > 0 across all 2000 steady state responses.
    let push_resp = |q: &mut OutputQueue, expected: &mut Vec<u8>, seq: usize| {
        let sid = (seq as u32) * 2 + 1;
        let hdr: Vec<u8> = (0..62)
            .map(|i| ((seq.wrapping_mul(17) + i * 3) & 0xff) as u8)
            .collect();
        q.inline_write_hint(hdr.len(), |out| out.extend_from_slice(&hdr));
        expected.extend_from_slice(&hdr);

        let body = Arc::clone(&bodies[seq % bodies.len()]);
        q.push_shared_data_run(sid, Arc::clone(&body), 0, body.len(), 16_384, true);
        frame::data(expected, sid, &body, true);
    };

    for seq in 0..8 {
        push_resp(&mut q, &mut expected, seq);
        q.assert_invariants();
    }

    for seq in 8..2008 {
        push_resp(&mut q, &mut expected, seq);
        q.assert_invariants();
        assert_eq!(
            q.inline.capacity(),
            INLINE_INITIAL_CAP,
            "pipelined static-h2 HEADERS must compact in place without growing past 4 KiB (seq={seq})"
        );

        // Drain roughly one response worth of wire bytes while keeping the queue
        // continuously non empty in segmented mode.
        let target_drain = (bodies[(seq - 8) % bodies.len()].len() + 62 + HEADER_LEN)
            .min(q.pending_len().saturating_sub(128));
        let mut drained = 0usize;
        while drained < target_drain {
            let cap = (target_drain - drained).min(steps[step_idx % steps.len()]);
            step_idx += 1;
            let mut iov = [IoSlice::new(&[]); 16];
            let (n, got) = q.fill_slices_capped(&mut iov, cap);
            assert!(n > 0 && got > 0);
            for s in &iov[..n] {
                observed.extend_from_slice(s);
            }
            q.advance(got);
            q.assert_invariants();
            drained += got;
        }
    }

    // Drain remaining tail completely.
    while q.pending_len() > 0 {
        let mut iov = [IoSlice::new(&[]); 16];
        let (n, got) = q.fill_slices_capped(&mut iov, 16_384);
        assert!(n > 0 && got > 0);
        for s in &iov[..n] {
            observed.extend_from_slice(s);
        }
        q.advance(got);
        q.assert_invariants();
    }

    assert_eq!(observed, expected);
    assert_eq!(q.inline.capacity(), INLINE_INITIAL_CAP);
    assert!(q.inline.is_empty());
    assert_eq!(q.inline_head, 0);
    assert_eq!(q.inline_segments, 0);
}

#[test]
fn output_queue_clears_inline_when_only_shared_remains_and_compacts_before_growth() {
    // 1. When inline_segments drops to 0 while SharedDataRun still sits in segments,
    //    inline must clear and reset inline_head to 0 immediately.
    let shared: Arc<[u8]> = Arc::from(vec![b'B'; 4096]);
    let mut q = OutputQueue::new();
    q.inline_write_hint(600, |out| out.extend_from_slice(&[b'H'; 600]));
    q.push_shared_data_run(1, Arc::clone(&shared), 0, shared.len(), 16_384, true);
    q.assert_invariants();
    assert_eq!(q.inline_segments, 1);

    // Advance past all 600 inline bytes plus 4 bytes into the 9B DATA header.
    q.advance(604);
    q.assert_invariants();
    assert_eq!(q.inline_segments, 0);
    assert!(
        q.inline.is_empty(),
        "inline vec must clear immediately when only SharedDataRun remains"
    );
    assert_eq!(q.inline_head, 0);
    assert_eq!(q.pending_len(), 5 + 4096);

    // Next inline write behind the active SharedDataRun starts fresh at offset 0.
    q.inline_write_hint(40, |out| out.extend_from_slice(&[b'T'; 40]));
    q.assert_invariants();
    assert_eq!(q.inline_segments, 1);
    assert_eq!(q.inline_head, 0);
    assert_eq!(q.inline.len(), 40);

    // Drain remaining SharedDataRun + trailing inline and check exact wire bytes.
    let mut got = Vec::new();
    while q.pending_len() > 0 {
        let mut iov = [IoSlice::new(&[]); 8];
        let (n, bytes) = q.fill_slices_capped(&mut iov, 1024);
        for s in &iov[..n] {
            got.extend_from_slice(s);
        }
        q.advance(bytes);
        q.assert_invariants();
    }
    let mut expect_tail = Vec::new();
    frame::data(&mut expect_tail, 1, &shared, true);
    let mut full_tail = expect_tail[4..].to_vec();
    full_tail.extend_from_slice(&[b'T'; 40]);
    assert_eq!(got, full_tail);

    // 2. Pure inline pre growth compaction reclaims dead prefix instead of reallocating.
    let mut pq = OutputQueue::new();
    let initial_cap = pq.inline.capacity();
    assert_eq!(initial_cap, INLINE_INITIAL_CAP);
    let first: Vec<u8> = (0..4000).map(|i| (i % 251) as u8).collect();
    pq.inline_write_hint(first.len(), |out| out.extend_from_slice(&first));
    pq.advance(3500);
    pq.assert_invariants();
    assert_eq!(pq.inline_head, 3500);
    assert_eq!(pq.live_inline_len(), 500);

    // Writing 1000 B exceeds remaining tail spare (96 B) but fits easily after compacting.
    let second: Vec<u8> = (0..1000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    pq.inline_write_hint(second.len(), |out| out.extend_from_slice(&second));
    pq.assert_invariants();
    assert_eq!(
        pq.inline.capacity(),
        initial_cap,
        "pure inline pre growth compaction must avoid reallocation"
    );
    assert_eq!(pq.inline_head, 0);
    let mut expected_pq = first[3500..].to_vec();
    expected_pq.extend_from_slice(&second);
    assert_eq!(pq.inline_slice(), Some(expected_pq.as_slice()));

    // 3. Anti thrash growth when genuine live bytes exceed 75% of capacity.
    let mut gq = OutputQueue::new();
    gq.inline_write_hint(4064, |out| out.resize(4064, 0x33));
    gq.advance(64);
    gq.assert_invariants();
    assert_eq!(gq.live_inline_len(), 4000);
    gq.inline_write_hint(62, |out| out.extend_from_slice(&[0x44; 62]));
    gq.assert_invariants();
    assert!(
        gq.inline.capacity() >= 8 * 1024,
        "high occupancy live working set must grow once to avoid repeated O(N^2) compactions"
    );
    assert_eq!(gq.pending_len(), 4062);
}

#[test]
fn output_queue_hysteresis_shrink_preserves_baseline_and_streaming_stability() {
    // Part A: baseline-h2 steady state (< 4 KiB pure inline + TerminalRun) never
    // reallocates, compacts, or shrinks across 500 ticks.
    let mut bq = OutputQueue::new();
    bq.attach_terminal_scratch(Box::new(TerminalRun::new()));
    let base_ptr = bq.inline.as_ptr();
    let base_cap = bq.inline.capacity();
    assert_eq!(base_cap, INLINE_INITIAL_CAP);

    for tick in 0..500u32 {
        for j in 0..32u32 {
            let sid = tick * 64 + j * 2 + 1;
            bq.append_terminal_response(sid, HEADER_LEN + 12, b"hello world!", |out| {
                frame::write_header(out, 12, frame::HEADERS, frame::END_HEADERS, sid);
                out.extend_from_slice(&[0x88; 12]);
            });
        }
        bq.seal_terminal();
        bq.assert_invariants();
        let pending = bq.pending_len();
        assert!(pending < INLINE_INITIAL_CAP);
        bq.advance(pending);
        bq.assert_invariants();
        assert_eq!(bq.inline.capacity(), base_cap);
        assert_eq!(
            bq.inline.as_ptr(),
            base_ptr,
            "baseline-h2 must never reallocate or shrink inline buffer on tick {tick}"
        );
    }

    // Part B: active large owned streaming (> INLINE_SHRINK_THRESHOLD each turn)
    // resets streak and never thrashes the allocator.
    let mut sq = OutputQueue::new();
    for _ in 0..20 {
        sq.inline_write_hint(64 * 1024, |out| out.resize(out.len() + 64 * 1024, 0xaa));
        let cap_after_write = sq.inline.capacity();
        assert!(cap_after_write >= 64 * 1024);
        sq.advance(64 * 1024);
        sq.assert_invariants();
        assert!(
            sq.inline.capacity() >= 64 * 1024,
            "active large owned streaming must not shrink on every empty drain"
        );
    }

    // Part C: transient spike shrinks cleanly to INLINE_SHRINK_TARGET after
    // INLINE_SHRINK_HYSTERESIS low water empty drains.
    let mut tq = OutputQueue::new();
    tq.inline_write_hint(64 * 1024, |out| out.resize(out.len() + 64 * 1024, 0xbb));
    assert!(tq.inline.capacity() >= 64 * 1024);
    tq.advance(64 * 1024); // empty drain #1
    tq.assert_invariants();
    assert!(tq.inline.capacity() >= 64 * 1024);

    for step in 2..INLINE_SHRINK_HYSTERESIS {
        tq.inline_write_hint(128, |out| out.extend_from_slice(&[0xcc; 128]));
        tq.advance(128);
        tq.assert_invariants();
        assert!(
            tq.inline.capacity() > INLINE_SHRINK_THRESHOLD,
            "must wait full hysteresis before shrinking (step={step})"
        );
    }
    tq.inline_write_hint(128, |out| out.extend_from_slice(&[0xcc; 128]));
    tq.advance(128); // empty drain #INLINE_SHRINK_HYSTERESIS
    tq.assert_invariants();
    assert_eq!(
        tq.inline.capacity(),
        INLINE_SHRINK_TARGET,
        "oversized inline buffer must shrink to INLINE_SHRINK_TARGET after hysteresis"
    );

    // Part D: transient spike followed by continuous segmented low water traffic
    // (inline_segments stays > 0) also shrinks cleanly without data loss.
    let mut mq = OutputQueue::new();
    let mut m_expected = Vec::new();
    let mut m_observed = Vec::new();
    let spike = vec![0x5a; 64 * 1024];
    mq.inline_write_hint(spike.len(), |out| out.extend_from_slice(&spike));
    m_expected.extend_from_slice(&spike);
    let shared: Arc<[u8]> = Arc::from(vec![0x7c; 1024]);
    mq.push_shared_data_run(1, Arc::clone(&shared), 0, shared.len(), 16_384, true);
    frame::data(&mut m_expected, 1, &shared, true);

    // Keep at least one inline + shared pair live while streaming small 64 B headers
    // across enough traffic to pass hysteresis compactions.
    let drain_prefix = |mq: &mut OutputQueue, observed: &mut Vec<u8>, bytes: usize| {
        let mut rem = bytes;
        while rem > 0 {
            let mut iov = [IoSlice::new(&[]); 8];
            let (n, got) = mq.fill_slices_capped(&mut iov, rem);
            assert!(n > 0 && got > 0);
            for s in &iov[..n] {
                observed.extend_from_slice(s);
            }
            mq.advance(got);
            mq.assert_invariants();
            rem -= got;
        }
    };

    for i in 0..1600u32 {
        let sid = i * 2 + 3;
        let hdr = [(i & 0xff) as u8; 64];
        mq.inline_write_hint(hdr.len(), |out| out.extend_from_slice(&hdr));
        m_expected.extend_from_slice(&hdr);
        mq.push_shared_data_run(sid, Arc::clone(&shared), 0, shared.len(), 16_384, true);
        frame::data(&mut m_expected, sid, &shared, true);
        if i == 0 {
            drain_prefix(
                &mut mq,
                &mut m_observed,
                spike.len() + HEADER_LEN + shared.len(),
            );
        } else {
            drain_prefix(
                &mut mq,
                &mut m_observed,
                hdr.len() + HEADER_LEN + shared.len(),
            );
        }
    }
    assert_eq!(
        mq.inline.capacity(),
        INLINE_SHRINK_TARGET,
        "continuous segmented low water traffic must shrink oversized inline buffer"
    );
    let rem = mq.pending_len();
    drain_prefix(&mut mq, &mut m_observed, rem);
    assert_eq!(m_observed, m_expected);
}

#[test]
fn shared_bodies_above_256_interleave_cleanly_with_terminal_grouping() {
    let mut cli = Client::new();
    let _ = cli.output();
    // Widen stream and connection flow control windows so all responses emit directly.
    cli.frame(frame::SETTINGS, 0, 0, &[0, 4, 0x00, 0x10, 0x00, 0x00]);
    cli.frame(frame::WINDOW_UPDATE, 0, 0, &(1024 * 1024u32).to_be_bytes());
    let _ = cli.output();

    cli.conn
        .attach_terminal_scratch(Box::new(TerminalRun::new()));

    let fields = [(&b"content-type"[..], &b"application/octet-stream"[..])];
    let mut warm_plan = None;
    let date_epoch = Some(1_760_000_000i64);
    let header_bound =
        crate::hpack::estimate_response_block_upper_bound(200, fields.into_iter(), true);

    // Warm an IndexedFieldPlan via send_dynamic_shared_with_date_hint_bound.
    let make_get = |cli: &mut Client, sid: u32, path: &'static str| {
        let mut wire = Vec::new();
        let blk = cli.block(&get_fields(path));
        frame::headers(&mut wire, sid, &blk, true, 16_384);
        wire
    };
    for sid in [1u32, 3, 5, 7, 9] {
        let req = make_get(&mut cli, sid, "/warm");
        cli.conn.recv_with_fast_path(&req, cli.now, |_req, resp| {
            assert!(resp.send_dynamic_shared_with_date_hint_bound(
                200,
                fields.into_iter(),
                date_epoch,
                AdmissionHint::StableRepresentation,
                header_bound,
                None,
                &mut warm_plan,
            ));
        });
        for frame in cli.output() {
            if frame.header.kind == frame::HEADERS {
                let _ = cli.fields(&frame.payload);
            }
        }
    }
    let plan = warm_plan.expect("warm IndexedFieldPlan");

    let body_12 = b"twelve-bytes";
    let body_256 = vec![b'A'; TERMINAL_BODY_MAX];
    let shared_257: Arc<[u8]> = Arc::from(vec![b'B'; TERMINAL_BODY_MAX + 1]);
    let shared_735: Arc<[u8]> =
        Arc::from((0..735usize).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let shared_3899: Arc<[u8]> = Arc::from(
        (0..3899usize)
            .map(|i| ((i * 7) % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let body_200 = vec![b'C'; 200];

    // Streams 11 and 13 (<= 256 B) group inside TerminalRun: H11, H13 in inline, D11, D13 in terminal.
    let mut batch1 = Vec::new();
    batch1.extend_from_slice(&make_get(&mut cli, 11, "/b12"));
    batch1.extend_from_slice(&make_get(&mut cli, 13, "/b256"));
    cli.conn
        .recv_with_fast_path(&batch1, cli.now, |req, resp| match req.stream_id {
            11 => assert!(resp.send_indexed_plan_inline(&plan, Some(body_12))),
            13 => assert!(resp.send_indexed_plan_inline(&plan, Some(&body_256))),
            other => panic!("unexpected stream {other}"),
        });
    assert_eq!(
        cli.conn.terminal_pending_len(),
        (HEADER_LEN + body_12.len()) + (HEADER_LEN + body_256.len()),
        "bodies <= 256 B must stay grouped in TerminalRun"
    );

    // Streams 15 (257 B), 17 (735 B), 19 (3899 B) use zero copy shared bodies (> 256 B),
    // sealing the prior TerminalRun cleanly, followed by stream 21 (200 B dynamic inline).
    let mut batch2 = Vec::new();
    batch2.extend_from_slice(&make_get(&mut cli, 15, "/b257"));
    batch2.extend_from_slice(&make_get(&mut cli, 17, "/b735"));
    batch2.extend_from_slice(&make_get(&mut cli, 19, "/b3899"));
    batch2.extend_from_slice(&make_get(&mut cli, 21, "/b200"));
    cli.conn
        .recv_with_fast_path(&batch2, cli.now, |req, resp| match req.stream_id {
            15 => assert!(resp.send_indexed_plan_shared(&plan, Some(Arc::clone(&shared_257)))),
            17 => assert!(resp.send_indexed_plan_shared(&plan, Some(Arc::clone(&shared_735)))),
            19 => {
                let mut next_plan = None;
                assert!(resp.send_dynamic_shared_with_date_hint_bound(
                    200,
                    fields.into_iter(),
                    date_epoch,
                    AdmissionHint::StableRepresentation,
                    header_bound,
                    Some(Arc::clone(&shared_3899)),
                    &mut next_plan,
                ));
            }
            21 => {
                let mut next_plan = None;
                assert!(resp.send_dynamic_headers_with_date_plan(
                    200,
                    fields.into_iter(),
                    date_epoch,
                    Some(&body_200),
                    &mut next_plan,
                ));
            }
            other => panic!("unexpected stream {other}"),
        });

    cli.conn.out.assert_invariants();
    assert_eq!(cli.conn.terminal_pending_len(), 0);
    assert_eq!(Arc::strong_count(&shared_257), 2);
    assert_eq!(Arc::strong_count(&shared_735), 2);
    assert_eq!(Arc::strong_count(&shared_3899), 2);
    assert!(
        cli.conn.out.inline.capacity() <= INLINE_INITIAL_CAP && cli.conn.out.inline.len() < 1024,
        "shared bodies > 256 B (257 + 735 + 3899 B) must never be copied into OutputQueue::inline (len={}, cap={})",
        cli.conn.out.inline.len(),
        cli.conn.out.inline.capacity()
    );

    // Drain via fill_output_slices_capped at misaligned steps and verify zero copy pointers.
    let mut raw_wire = Vec::new();
    let mut saw_shared_ptr = [false; 3];
    let shared_ranges = [
        (shared_257.as_ptr() as usize, shared_257.len()),
        (shared_735.as_ptr() as usize, shared_735.len()),
        (shared_3899.as_ptr() as usize, shared_3899.len()),
    ];
    let drain_steps = [13usize, 512, 4096];
    let mut idx = 0usize;
    while cli.conn.has_buffered_output() {
        let mut iov = [IoSlice::new(&[]); 16];
        let (n, got) = cli
            .conn
            .fill_output_slices_capped(&mut iov, drain_steps[idx % drain_steps.len()]);
        idx += 1;
        assert!(n > 0 && got > 0);
        for s in &iov[..n] {
            let p = s.as_ptr() as usize;
            for (slot, &(base, len)) in shared_ranges.iter().enumerate() {
                if p >= base && p + s.len() <= base + len {
                    saw_shared_ptr[slot] = true;
                }
            }
            raw_wire.extend_from_slice(s);
        }
        cli.conn.advance_output(got);
        cli.conn.out.assert_invariants();
    }
    assert!(
        saw_shared_ptr.iter().all(|&b| b),
        "all shared bodies (257 B, 735 B, 3899 B) must be served zero copy from Arc<[u8]>"
    );
    assert_eq!(Arc::strong_count(&shared_257), 1);
    assert_eq!(Arc::strong_count(&shared_735), 1);
    assert_eq!(Arc::strong_count(&shared_3899), 1);

    let mut frames = Vec::new();
    let mut rest = &raw_wire[..];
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
    // Decode every HEADERS block in wire order to verify HPACK synchronization.
    for frame in &frames {
        if frame.header.kind == frame::HEADERS {
            let decoded = cli.fields(&frame.payload);
            assert!(decoded.iter().any(|(n, v)| n == ":status" && v == "200"));
        }
    }
    // Expected order: H11, H13, D11, D13 (grouped), then H15, D15, H17, D17, H19, D19, H21, D21.
    let summary: Vec<(u8, u32, usize)> = frames
        .iter()
        .map(|f| (f.header.kind, f.header.stream, f.payload.len()))
        .collect();
    assert_eq!(summary.len(), 12);
    assert_eq!(summary[0].0, frame::HEADERS);
    assert_eq!(summary[0].1, 11);
    assert_eq!(summary[1].0, frame::HEADERS);
    assert_eq!(summary[1].1, 13);
    assert_eq!(summary[2], (frame::DATA, 11, 12));
    assert_eq!(summary[3], (frame::DATA, 13, 256));
    assert_eq!(summary[4].0, frame::HEADERS);
    assert_eq!(summary[4].1, 15);
    assert_eq!(summary[5], (frame::DATA, 15, 257));
    assert_eq!(summary[6].0, frame::HEADERS);
    assert_eq!(summary[6].1, 17);
    assert_eq!(summary[7], (frame::DATA, 17, 735));
    assert_eq!(summary[8].0, frame::HEADERS);
    assert_eq!(summary[8].1, 19);
    assert_eq!(summary[9], (frame::DATA, 19, 3899));
    assert_eq!(summary[10].0, frame::HEADERS);
    assert_eq!(summary[10].1, 21);
    assert_eq!(summary[11], (frame::DATA, 21, 200));
    assert_eq!(frames[2].payload, body_12);
    assert_eq!(frames[3].payload, body_256);
    assert_eq!(frames[5].payload, &shared_257[..]);
    assert_eq!(frames[7].payload, &shared_735[..]);
    assert_eq!(frames[9].payload, &shared_3899[..]);
    assert_eq!(frames[11].payload, body_200);

    // After returning to pure inline mode, TerminalRun grouping resumes immediately.
    let mut batch3 = Vec::new();
    batch3.extend_from_slice(&make_get(&mut cli, 23, "/r1"));
    batch3.extend_from_slice(&make_get(&mut cli, 25, "/r2"));
    cli.conn
        .recv_with_fast_path(&batch3, cli.now, |req, resp| match req.stream_id {
            23 | 25 => assert!(resp.send_indexed_plan_inline(&plan, Some(body_12))),
            other => panic!("unexpected stream {other}"),
        });
    assert_eq!(
        cli.conn.terminal_pending_len(),
        2 * (HEADER_LEN + body_12.len())
    );
    let scratch = cli.conn.detach_terminal_scratch().unwrap();
    assert!(scratch.is_empty());
    let resumed = cli.output();
    assert_eq!(resumed.len(), 4);
    assert_eq!(
        (resumed[0].header.kind, resumed[0].header.stream),
        (frame::HEADERS, 23)
    );
    assert_eq!(
        (resumed[1].header.kind, resumed[1].header.stream),
        (frame::HEADERS, 25)
    );
    assert_eq!(
        (resumed[2].header.kind, resumed[2].header.stream),
        (frame::DATA, 23)
    );
    assert_eq!(
        (resumed[3].header.kind, resumed[3].header.stream),
        (frame::DATA, 25)
    );
}
