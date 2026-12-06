//! Crafted upstream frames and control-plane tests.

use super::*;

pub(super) fn hostile_ready() -> (Connection, u32) {
    let (mut c, _) = pair();
    let id = c.open(&request(&[]), true).unwrap();
    c.take_output();
    (c, id)
}

#[test]
fn push_promise_is_connection_error() {
    let (mut c, id) = hostile_ready();
    assert_eq!(
        c.recv(&raw(frame::PUSH_PROMISE, 0, id, &[0; 4]))
            .unwrap_err()
            .code,
        ErrorCode::Protocol
    );
}

#[test]
fn data_on_idle_stream_is_connection_error() {
    let (mut c, id) = hostile_ready();
    assert_eq!(
        c.recv(&raw(frame::DATA, 0, id + 2, b"x")).unwrap_err().code,
        ErrorCode::Protocol
    );
}

#[test]
fn malformed_response_heads_reset_the_stream() {
    for bad in [
        fields(&[(":status", "20x")]),
        fields(&[(":status", "101")]),
        fields(&[(":method", "GET"), (":status", "200")]),
        fields(&[("x-first", "yes"), (":status", "200")]),
        fields(&[(":status", "200"), ("connection", "close")]),
        fields(&[(":status", "200"), ("te", "trailers")]),
        fields(&[(":status", "200"), ("content-length", "2")]),
    ] {
        let (mut c, id) = hostile_ready();
        let mut encoder = Encoder::new();
        let mut block = Vec::new();
        encoder.encode(bad.iter(), &mut block);
        let mut bytes = Vec::new();
        frame::headers(
            &mut bytes,
            id,
            &block,
            bad.iter().any(|(n, _)| n == b"content-length"),
            16384,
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
}

#[test]
fn content_length_mismatch_on_data_end_resets_stream() {
    let (mut c, id) = hostile_ready();
    let mut encoder = Encoder::new();
    let mut block = Vec::new();
    encoder.encode(
        fields(&[(":status", "200"), ("content-length", "2")]).iter(),
        &mut block,
    );
    let mut bytes = Vec::new();
    frame::headers(&mut bytes, id, &block, false, 16384);
    bytes.extend_from_slice(&raw(frame::DATA, frame::END_STREAM, id, b"x"));
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(matches!(c.poll_event(), Some(Event::Response { .. })));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Reset {
            code: ErrorCode::Protocol,
            ..
        })
    ));
}

#[test]
fn window_overflow_is_connection_error() {
    let (mut c, _) = hostile_ready();
    let n = 0x7fff_ffffu32.to_be_bytes();
    assert_eq!(
        c.recv(&raw(frame::WINDOW_UPDATE, 0, 0, &n))
            .unwrap_err()
            .code,
        ErrorCode::FlowControl
    );
}

#[test]
fn ping_flood_hits_budget() {
    let cfg = Config {
        junk_burst: 3,
        ..Config::default()
    };
    let mut c = Connection::new(cfg);
    let mut settings = Vec::new();
    frame::settings(&mut settings, &[]);
    c.recv(&settings).unwrap();
    let ping = raw(frame::PING, 0, 0, &[0; 8]);
    for _ in 0..3 {
        c.recv(&ping).unwrap();
    }
    assert_eq!(c.recv(&ping).unwrap_err().code, ErrorCode::EnhanceYourCalm);
}

fn head_block(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    Encoder::new().encode(fields(pairs).iter(), &mut block);
    block
}

#[test]
fn responses_without_content_may_carry_content_length() {
    // RFC 9113 section 8.1.1: a 304 or any response to HEAD has no content;
    // its content-length describes the representation.
    for (method, status) in [("HEAD", "200"), ("GET", "304")] {
        let (mut c, _) = pair();
        let request = fields(&[
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.test"),
            (":path", "/"),
        ]);
        let id = c.open(&request, true).unwrap();
        let mut bytes = Vec::new();
        let block = head_block(&[(":status", status), ("content-length", "1234")]);
        frame::headers(&mut bytes, id, &block, true, 16384);
        assert_eq!(c.recv(&bytes), Ok(bytes.len()));
        match c.poll_event() {
            Some(Event::Response {
                end_stream: true,
                fields,
                ..
            }) => assert!(fields.contains(&(b"content-length".to_vec(), b"1234".to_vec()))),
            other => panic!("{method} {status}: {other:?}"),
        }
    }

    // DATA on a response to HEAD is malformed, whatever content-length says.
    let (mut c, _) = pair();
    let request = fields(&[
        (":method", "HEAD"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/"),
    ]);
    let id = c.open(&request, true).unwrap();
    let mut bytes = Vec::new();
    let block = head_block(&[(":status", "200"), ("content-length", "1")]);
    frame::headers(&mut bytes, id, &block, false, 16384);
    bytes.extend_from_slice(&raw(frame::DATA, frame::END_STREAM, id, b"x"));
    assert_eq!(c.recv(&bytes), Ok(bytes.len()));
    assert!(matches!(c.poll_event(), Some(Event::Response { .. })));
    assert!(matches!(
        c.poll_event(),
        Some(Event::Reset {
            code: ErrorCode::Protocol,
            ..
        })
    ));
}

#[test]
fn goaway_repeats_spend_the_budget() {
    let cfg = Config {
        junk_burst: 2,
        ..Config::default()
    };
    let mut c = Connection::new(cfg);
    let mut settings = Vec::new();
    frame::settings(&mut settings, &[]);
    c.recv(&settings).unwrap();
    let goaway = raw(frame::GOAWAY, 0, 0, &[0; 8]);
    for _ in 0..3 {
        c.recv(&goaway).unwrap();
    }
    assert_eq!(
        c.recv(&goaway).unwrap_err().code,
        ErrorCode::EnhanceYourCalm
    );
}
