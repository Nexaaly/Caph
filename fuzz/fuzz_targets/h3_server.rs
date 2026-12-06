//! HTTP/3 (RFC 9114) stream events from a client into the sans-IO server
//! (caph-http `h3::server`): data on request and unidirectional streams,
//! resets and STOP_SENDING, in any order.
#![no_main]

use std::time::Instant;

use caph_fuzz::Bytes;
use caph_http::h3::{Config, Connection};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new(Config::default());
    let now = Instant::now();
    // Our control stream, as the driver opens it.
    conn.open_control(3, 0x21);
    let mut bytes = Bytes::new(data);
    while let Some(op) = bytes.u8() {
        // Client bidirectional streams 0, 4 .. 20; client unidirectional 2, 6, 10, 14.
        let stream = match op & 0x07 {
            n @ 0..=5 => u64::from(n) * 4,
            n => 2 + u64::from(n - 6) * 4 + if op & 0x08 != 0 { 8 } else { 0 },
        };
        let code = u64::from(op);
        let result = match op >> 4 {
            0..=11 => {
                let chunk = bytes.chunk().unwrap_or_default();
                conn.recv(stream, chunk, op >> 4 == 11)
            }
            12 => conn.on_reset(stream, code, now),
            13 => conn.on_stop_sending(stream, code, now),
            14 => {
                conn.request_done(stream);
                Ok(())
            }
            _ => {
                let _ = conn.shutdown();
                Ok(())
            }
        };
        while conn.poll_event().is_some() {}
        while conn.poll_action().is_some() {}
        if result.is_err() {
            break;
        }
    }
});
