//! The sans-IO HTTP/2 client connection. This owns stream lifetimes, flow
//! control, HPACK state, output, and the bounded flight recorder. `frames`
//! handles peer frames; `app` handles requests and application commands.

use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

use caph_obs::trace::Trace;

use super::{
    DEFAULT_WINDOW, ErrorCode, MAX_WINDOW, MIN_FRAME_SIZE, PREFACE,
    frame::{self, FrameHeader, HEADER_LEN},
    setting,
};
use crate::{
    hpack::{Decoder, Encoder, FieldList},
    limit::Bucket,
};

/// Limits advertised to the server and enforced on received responses.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub max_concurrent_streams_we_allow: u32,
    pub stream_window: u32,
    pub connection_window: u32,
    pub max_header_list: usize,
    pub max_field_block: usize,
    pub junk_burst: u32,
    pub reset_burst: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_concurrent_streams_we_allow: 128,
            stream_window: 256 * 1024,
            connection_window: 1024 * 1024,
            max_header_list: 64 * 1024,
            max_field_block: 128 * 1024,
            junk_burst: 1000,
            reset_burst: 200,
        }
    }
}

/// Why an outbound stream could not be opened. No stream ID or HPACK state is
/// consumed when this is returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    InvalidFields(&'static str),
    ConcurrentLimit,
    GoAway,
    Exhausted,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionError {
    pub code: ErrorCode,
    pub reason: &'static str,
}

/// Application-visible events. A final HEADERS with END_STREAM is expressed
/// by `Response { end_stream: true }`; DATA or trailers endings emit `End`.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Interim {
        stream: u32,
        status: u16,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Response {
        stream: u32,
        status: u16,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        end_stream: bool,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
    },
    End {
        stream: u32,
        trailers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Reset {
        stream: u32,
        code: ErrorCode,
    },
    GoAway {
        last_stream: u32,
        code: ErrorCode,
    },
    Drained {
        stream: u32,
        bytes: usize,
    },
}

#[derive(Debug)]
enum End {
    Plain,
    Trailers(Vec<(Vec<u8>, Vec<u8>)>),
}

#[derive(Debug)]
struct Stream {
    send_open: bool,
    recv_open: bool,
    responded: bool,
    app_done: bool,
    closed_by_us: bool,
    send_window: i64,
    recv_window: i64,
    recv_credit: u32,
    unreleased: usize,
    /// The request was HEAD: its response has no content (RFC 9110 section 9.3.2).
    head_request: bool,
    content_length: Option<u64>,
    received: u64,
    out_length: Option<u64>,
    out_queued: u64,
    pending: VecDeque<Vec<u8>>,
    offset: usize,
    end: Option<End>,
    scheduled: bool,
}

impl Stream {
    fn closed(&self) -> bool {
        !self.send_open && !self.recv_open
    }
    fn has_output(&self) -> bool {
        !self.pending.is_empty() || self.end.is_some()
    }
}

#[derive(Debug)]
struct Continuation {
    stream: u32,
    end_stream: bool,
    self_dependent: bool,
    frames: u16,
    block: Vec<u8>,
}

/// Cap on CONTINUATION frames for one field block (RFC 9113 section 10.5).
const MAX_CONTINUATION_FRAMES: u16 = 32;

const CLOSED_MEMORY: usize = 512;
const OUTPUT_HIGH_WATER: usize = 256 * 1024;
const QUANTUM: usize = 16 * 1024;

pub struct Connection {
    config: Config,
    out: Vec<u8>,
    decoder: Decoder,
    encoder: Encoder,
    fields: FieldList,
    block: Vec<u8>,
    peer_window: i64,
    peer_max_frame: usize,
    peer_max_streams: u32,
    peer_max_header_list: Option<u32>,
    send_window: i64,
    recv_window: i64,
    recv_credit: u32,
    streams: HashMap<u32, Stream>,
    closed: VecDeque<(u32, bool)>,
    next_id: u32,
    continuation: Option<Continuation>,
    events: VecDeque<Event>,
    ready: VecDeque<u32>,
    first_settings: bool,
    peer_goaway: Option<u32>,
    shutdown: bool,
    failed: Option<ConnectionError>,
    junk: Bucket,
    resets: Bucket,
    trace: Trace,
}

impl Connection {
    /// Queues the prior-knowledge preface (RFC 9113 sections 3.3 and 3.4).
    pub fn new(mut config: Config) -> Self {
        config.stream_window = config.stream_window.min(MAX_WINDOW as u32);
        config.connection_window = config
            .connection_window
            .clamp(DEFAULT_WINDOW, MAX_WINDOW as u32);
        config.max_header_list = config.max_header_list.min(u32::MAX as usize);
        let mut out = Vec::with_capacity(16 * 1024);
        out.extend_from_slice(PREFACE);
        frame::settings(
            &mut out,
            &[
                (setting::ENABLE_PUSH, 0),
                (
                    setting::MAX_CONCURRENT_STREAMS,
                    config.max_concurrent_streams_we_allow,
                ),
                (setting::INITIAL_WINDOW_SIZE, config.stream_window),
                (setting::MAX_HEADER_LIST_SIZE, config.max_header_list as u32),
            ],
        );
        if config.connection_window > DEFAULT_WINDOW {
            frame::window_update(&mut out, 0, config.connection_window - DEFAULT_WINDOW);
        }
        Self {
            config,
            out,
            decoder: Decoder::new(4096),
            encoder: Encoder::new(),
            fields: FieldList::default(),
            block: Vec::new(),
            peer_window: i64::from(DEFAULT_WINDOW),
            peer_max_frame: MIN_FRAME_SIZE as usize,
            peer_max_streams: u32::MAX,
            peer_max_header_list: None,
            send_window: i64::from(DEFAULT_WINDOW),
            recv_window: i64::from(config.connection_window),
            recv_credit: 0,
            streams: HashMap::new(),
            closed: VecDeque::new(),
            next_id: 1,
            continuation: None,
            events: VecDeque::new(),
            ready: VecDeque::new(),
            first_settings: false,
            peer_goaway: None,
            shutdown: false,
            failed: None,
            junk: Bucket::new(f64::from(config.junk_burst), 200.0),
            resets: Bucket::new(f64::from(config.reset_burst), 50.0),
            trace: Trace::new(),
        }
    }

    pub fn output(&mut self) -> &mut Vec<u8> {
        &mut self.out
    }
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }
    pub fn trace(&self) -> &Trace {
        &self.trace
    }
    pub fn failure(&self) -> Option<ConnectionError> {
        self.failed
    }
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }
    /// The peer's advisory limit for header lists we encode.
    pub fn peer_max_header_list(&self) -> Option<u32> {
        self.peer_max_header_list
    }
    pub fn is_idle(&self) -> bool {
        self.streams.is_empty()
    }
    /// Whether the server's first SETTINGS arrived (RFC 9113 section 3.4):
    /// from then on its limits, such as MAX_CONCURRENT_STREAMS, are known.
    pub fn is_ready(&self) -> bool {
        self.first_settings
    }
    pub fn wants_read(&self) -> bool {
        self.failed.is_none() && self.out.len() < OUTPUT_HIGH_WATER
    }

    /// Consumes whole frames only; the caller retains a partial frame. Once a
    /// connection error occurs the connection is terminal and GOAWAY is queued.
    pub fn recv(&mut self, input: &[u8]) -> Result<usize, ConnectionError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let mut used = 0;
        while input.len() - used >= HEADER_LEN {
            let header =
                FrameHeader::parse(input[used..used + HEADER_LEN].try_into().expect("9 bytes"));
            if header.length > MIN_FRAME_SIZE {
                return Err(self.fail(ErrorCode::FrameSize, "frame exceeds advertised maximum"));
            }
            let end = used + HEADER_LEN + header.length as usize;
            if end > input.len() {
                break;
            }
            self.trace.record(
                rx_name(header.kind, header.has(frame::END_STREAM)),
                u64::from(header.stream),
                u64::from(header.length),
            );
            if !self.first_settings && (header.kind != frame::SETTINGS || header.has(frame::ACK)) {
                return Err(self.fail(ErrorCode::Protocol, "first frame is not SETTINGS"));
            }
            // RFC 9113 section 4.3: a field block is contiguous.
            if self
                .continuation
                .as_ref()
                .is_some_and(|p| header.kind != frame::CONTINUATION || header.stream != p.stream)
            {
                return Err(self.fail(ErrorCode::Protocol, "interrupted field block"));
            }
            if let Err(error) =
                self.handle_frame(header, &input[used + HEADER_LEN..end], Instant::now())
            {
                return Err(self.fail(error.code, error.reason));
            }
            used = end;
        }
        self.return_connection_credit();
        Ok(used)
    }

    fn fail(&mut self, code: ErrorCode, reason: &'static str) -> ConnectionError {
        let error = ConnectionError { code, reason };
        if self.failed.is_none() {
            self.trace
                .record("tx GOAWAY code={a:x}", u64::from(code.to_u32()), 0);
            frame::goaway(&mut self.out, 0, code);
            for (&id, stream) in &self.streams {
                if !stream.closed() && !stream.app_done {
                    self.events.push_back(Event::Reset { stream: id, code });
                }
            }
            self.failed = Some(error);
        }
        error
    }

    fn error(code: ErrorCode, reason: &'static str) -> ConnectionError {
        ConnectionError { code, reason }
    }

    fn spend_junk(&mut self, now: Instant) -> Result<(), ConnectionError> {
        if self.junk.take(now) {
            Ok(())
        } else {
            Err(Self::error(
                ErrorCode::EnhanceYourCalm,
                "control frame budget",
            ))
        }
    }

    fn stream_error(
        &mut self,
        id: u32,
        code: ErrorCode,
        now: Instant,
    ) -> Result<(), ConnectionError> {
        if !self.resets.take(now) {
            return Err(Self::error(ErrorCode::EnhanceYourCalm, "reset budget"));
        }
        self.trace.record(
            "tx RST_STREAM stream={a} code={b:x}",
            u64::from(id),
            u64::from(code.to_u32()),
        );
        frame::rst_stream(&mut self.out, id, code);
        if let Some(stream) = self.streams.get_mut(&id) {
            let open = !stream.closed();
            stream.send_open = false;
            stream.recv_open = false;
            stream.closed_by_us = true;
            stream.pending.clear();
            stream.end = None;
            if open && !stream.app_done {
                self.events.push_back(Event::Reset { stream: id, code });
            }
            self.after_close(id);
        }
        Ok(())
    }

    fn after_close(&mut self, id: u32) {
        if !self
            .streams
            .get(&id)
            .is_some_and(|s| s.closed() && s.app_done)
        {
            return;
        }
        let stream = self.streams.remove(&id).expect("present");
        self.recv_credit = self.recv_credit.saturating_add(stream.unreleased as u32);
        if self.closed.len() == CLOSED_MEMORY {
            self.closed.pop_front();
        }
        self.closed.push_back((id, stream.closed_by_us));
        self.return_connection_credit();
    }

    fn return_connection_credit(&mut self) {
        if self.failed.is_some() {
            return;
        }
        if self.recv_credit >= (self.config.connection_window / 4).max(1) {
            frame::window_update(&mut self.out, 0, self.recv_credit);
            self.recv_window += i64::from(self.recv_credit);
            self.recv_credit = 0;
        }
    }

    fn return_stream_credit(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.recv_open && stream.recv_credit >= (self.config.stream_window / 4).max(1) {
            frame::window_update(&mut self.out, id, stream.recv_credit);
            stream.recv_window += i64::from(stream.recv_credit);
            stream.recv_credit = 0;
        }
    }

    fn schedule_blocked(&mut self) {
        for (&id, stream) in &mut self.streams {
            if stream.has_output() && !stream.scheduled {
                stream.scheduled = true;
                self.ready.push_back(id);
            }
        }
    }
}

fn rx_name(kind: u8, end: bool) -> &'static str {
    match (kind, end) {
        (frame::DATA, false) => "rx DATA stream={a} len={b}",
        (frame::DATA, true) => "rx DATA stream={a} len={b} END_STREAM",
        (frame::HEADERS, false) => "rx HEADERS stream={a} len={b}",
        (frame::HEADERS, true) => "rx HEADERS stream={a} len={b} END_STREAM",
        (frame::SETTINGS, _) => "rx SETTINGS len={b}",
        (frame::RST_STREAM, _) => "rx RST_STREAM stream={a}",
        (frame::PING, _) => "rx PING",
        (frame::GOAWAY, _) => "rx GOAWAY len={b}",
        (frame::WINDOW_UPDATE, _) => "rx WINDOW_UPDATE stream={a}",
        (frame::CONTINUATION, _) => "rx CONTINUATION stream={a} len={b}",
        (frame::PUSH_PROMISE, _) => "rx PUSH_PROMISE stream={a}",
        (frame::PRIORITY, _) => "rx PRIORITY stream={a}",
        _ => "rx unknown frame stream={a} len={b}",
    }
}

mod app;
mod frames;
#[cfg(test)]
mod tests;
mod validation;
