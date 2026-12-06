//! QUIC streams and flow control after the handshake (caph-quic `streams`):
//! a peer's STREAM, RESET_STREAM, STOP_SENDING, MAX_* frames in any order and
//! with any IDs, interleaved with what the HTTP/3 driver does on its side
//! (accept, read, write, finish, reset, stop, pin) and with our sent frames
//! being acknowledged or lost.
#![no_main]

use caph_fuzz::Bytes;
use caph_quic::{
    params::TransportParams,
    recovery::SentFrame,
    streams::{Limits, Streams},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut streams = Streams::new(Limits::default());
    streams.set_peer_params(&TransportParams {
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_local: 1 << 16,
        initial_max_stream_data_bidi_remote: 1 << 16,
        initial_max_stream_data_uni: 1 << 16,
        initial_max_streams_bidi: 16,
        initial_max_streams_uni: 16,
        ..TransportParams::default()
    });
    // Streams the application holds, as the driver does: it reads the ones
    // the peer opened and writes bidirectional ones and its own.
    let mut readable: Vec<u64> = Vec::new();
    let mut writable: Vec<u64> = Vec::new();
    let mut sent: Vec<SentFrame> = Vec::new();
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    let mut bytes = Bytes::new(data);
    while let Some(op) = bytes.u8() {
        let arg = bytes.u8().unwrap_or(0);
        // Any stream ID a peer might name: client and server, bidi and uni.
        let peer_id = u64::from(arg % 32);
        let pick = |ids: &Vec<u64>| (!ids.is_empty()).then(|| ids[usize::from(arg) % ids.len()]);
        let (read_id, write_id) = (pick(&readable), pick(&writable));
        let result = match op % 18 {
            0..=3 => {
                let offset = u64::from(bytes.u16().unwrap_or(0));
                let data = bytes.chunk().unwrap_or_default();
                streams.on_stream(peer_id, offset, data, op & 0x80 != 0)
            }
            4 => {
                streams.on_reset_stream(peer_id, u64::from(op), u64::from(bytes.u16().unwrap_or(0)))
            }
            5 => streams.on_stop_sending(peer_id, u64::from(op)),
            6 => streams.on_max_stream_data(peer_id, u64::from(bytes.u16().unwrap_or(0)) << 4),
            7 => {
                streams.on_max_data(u64::from(bytes.u16().unwrap_or(0)) << 8);
                Ok(())
            }
            8 => {
                streams.on_max_streams(op & 0x80 != 0, u64::from(arg));
                Ok(())
            }
            9 => {
                if let Some(id) = read_id {
                    let _ = streams.read(id, &mut buf);
                }
                Ok(())
            }
            10 => {
                if let Some(id) = write_id {
                    let chunk = bytes.chunk().unwrap_or_default();
                    let _ = streams.write(id, chunk);
                }
                Ok(())
            }
            11 => {
                if let Some(id) = write_id {
                    streams.finish(id);
                }
                Ok(())
            }
            12 => {
                if let Some(id) = write_id {
                    streams.reset(id, u64::from(op));
                }
                Ok(())
            }
            13 => {
                if let Some(id) = read_id {
                    streams.stop(id, u64::from(op));
                }
                Ok(())
            }
            14 => {
                if let Some(id) = read_id.or(write_id) {
                    if op & 0x80 != 0 {
                        streams.pin(id);
                    } else {
                        streams.unpin(id);
                    }
                }
                Ok(())
            }
            15 => {
                out.clear();
                streams.write_frames(&mut out, 1200, &mut sent);
                Ok(())
            }
            16 => {
                if let Some(id) = streams.open_uni() {
                    writable.push(id);
                }
                Ok(())
            }
            _ => {
                if !sent.is_empty() {
                    let frame = sent.swap_remove(usize::from(arg) % sent.len());
                    if op & 0x80 != 0 {
                        streams.on_frame_acked(&frame);
                    } else {
                        streams.on_frame_lost(&frame);
                    }
                }
                Ok(())
            }
        };
        // A transport error closes the connection: nothing after it counts.
        if result.is_err() {
            break;
        }
        while let Some(id) = streams.accept_bidi() {
            readable.push(id);
            writable.push(id);
        }
        while let Some(id) = streams.accept_uni() {
            readable.push(id);
        }
        let _ = streams.take_readable().count();
        let _ = streams.take_writable().count();
        for id in streams.take_closed() {
            readable.retain(|&o| o != id);
            writable.retain(|&o| o != id);
        }
        let _ = streams.take_peer_stopped();
    }
});
