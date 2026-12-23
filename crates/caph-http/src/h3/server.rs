//! The server side of an HTTP/3 connection (RFC 9114), over stream bytes.
//!
//! Client-initiated bidirectional streams are requests (section 6.1): a
//! HEADERS frame, DATA frames, optionally a trailing HEADERS frame, then
//! the stream's end. Client unidirectional streams start with a type
//! (section 6.2): one control stream whose first frame is SETTINGS, at most
//! one QPACK encoder and one decoder stream (checked against our
//! zero-capacity table), and unknown types, whose reading we stop.
//!
//! Errors come in two sizes (section 8): a stream error aborts one request
//! ([`Action::Abort`], and [`Event::Reset`] if its handler is running); a
//! connection error is returned as [`H3Error`] and closes the connection.
//! A request state lingers in `Done` after it ends so late bytes on the
//! same stream are ignored, until the transport says the stream is gone
//! ([`Connection::forget`]).
//!
//! A client may cancel a request (RESET_STREAM on its side, STOP_SENDING on
//! ours); a running handler is told with [`Event::Reset`], and a request not
//! read yet is never started. Cancelling is budgeted like HTTP/2's resets:
//! a client cancelling faster than [`CANCEL_RATE`] per second (after a burst
//! of [`CANCEL_BURST`]) gets H3_EXCESSIVE_LOAD, since each cancelled request
//! can cost a handler and an upstream connection (the "rapid reset" pattern).

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use super::{
    H3Error, code,
    fast::{self, FastH3Request},
    frame::{self, FrameReader, Item, ItemRef, kind},
    setting, stream_type,
};
use crate::{
    fields::{self, Request},
    hpack::FieldList,
    limit::Bucket,
    qpack::{self, QpackError},
};

/// Control-stream frames are small; this bounds what we buffer for one.
const MAX_CONTROL_FRAME: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The largest decoded request field section, sent as
    /// SETTINGS_MAX_FIELD_SECTION_SIZE (section 4.2.2); larger ones get 431.
    pub max_field_section_size: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            max_field_section_size: 64 * 1024,
        }
    }
}

#[derive(Debug)]
pub enum Event {
    Request {
        stream: u64,
        request: Request,
        /// The stream ended with its HEADERS frame: no body follows.
        end_stream: bool,
    },
    Data {
        stream: u64,
        data: Vec<u8>,
    },
    /// The request body ended; `trailers` are `name: value\r\n` lines.
    End {
        stream: u64,
        trailers: Vec<u8>,
    },
    /// The request stream was reset or failed; its handler should stop.
    Reset {
        stream: u64,
        code: u64,
    },
    /// The client is going away (section 5.2).
    GoAway {
        id: u64,
    },
}

/// What the transport must do.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Write {
        stream: u64,
        data: Vec<u8>,
        fin: bool,
    },
    /// A stream error: reset our side and stop the client's (section 8).
    Abort { stream: u64, code: u64 },
    /// Reset our sending side (RESET_STREAM) only; the client's receiving
    /// side is already closed (RFC 9114 section 4.1.1).
    Reset { stream: u64, code: u64 },
    /// Stop reading the client's side (STOP_SENDING) only.
    StopReading { stream: u64, code: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Headers,
    Body {
        content_length: Option<u64>,
        received: u64,
    },
    /// Trailers arrived; only the stream's end may follow.
    Trailers,
    /// Ended, failed or rejected: further bytes are ignored.
    Done,
}

struct RequestState {
    phase: Phase,
    /// When the first byte arrived while awaiting initial `HEADERS`, never
    /// reset by subsequent partial bytes; cleared once `Phase::Headers` ends.
    header_started: Option<Instant>,
    trailers: Vec<u8>,
    /// A Request event went out, so a failure must reach its handler.
    announced: bool,
    /// The client cancelled it (counted once against the budget).
    cancelled: bool,
    /// Whether this stream already received one non empty tiny DATA frame
    /// without spending from the junk budget.
    seen_tiny_data: bool,
}

struct RequestStream {
    frames: FrameReader,
    state: RequestState,
}

enum Uni {
    /// The stream type has not arrived yet.
    Pending(Vec<u8>),
    Control {
        frames: FrameReader,
        settings: bool,
    },
    Encoder(Vec<u8>),
    Decoder(Vec<u8>),
    Ignored,
}

/// Cancelled requests a client may burst, then sustain per second (the
/// HTTP/2 reset budget).
pub const CANCEL_BURST: f64 = 200.0;
pub const CANCEL_RATE: f64 = 50.0;
/// Non productive frames (empty DATA, repeated tiny non final DATA on one
/// stream, unknown or reserved types) a client may burst, then sustain per
/// second (matching HTTP/2's junk budget; RFC 9114 section 10.8).
pub const JUNK_BURST: f64 = 1000.0;
pub const JUNK_RATE: f64 = 200.0;
/// Non final DATA frames strictly smaller than this threshold spend from the
/// junk budget starting at the second tiny DATA frame on a stream, blocking
/// 1 byte DATA frame floods while leaving single frame small POSTs, segmented
/// small bodies, and bodies followed by trailers uncharged.
const TINY_DATA_FRAME: u64 = 64;

pub struct Connection {
    config: Config,
    cancels: Bucket,
    junk: Bucket,
    requests: HashMap<u64, RequestStream>,
    uni: HashMap<u64, Uni>,
    have_control: bool,
    have_encoder: bool,
    have_decoder: bool,
    /// The client's SETTINGS_MAX_FIELD_SECTION_SIZE, for our responses.
    peer_max_field_section: Option<u64>,
    peer_goaway: Option<u64>,
    max_push_id: Option<u64>,
    control: Option<u64>,
    /// The GOAWAY we sent: requests at or above it are rejected.
    goaway: Option<u64>,
    /// One past the highest request stream seen (the GOAWAY boundary).
    next_request: u64,
    events: VecDeque<Event>,
    actions: VecDeque<Action>,
    fields: FieldList,
    qpack_scratch: qpack::DecodeScratch,
    scratch: Vec<u8>,
}

impl Connection {
    pub fn new(config: Config) -> Connection {
        Connection {
            config,
            cancels: Bucket::new(CANCEL_BURST, CANCEL_RATE),
            junk: Bucket::new(JUNK_BURST, JUNK_RATE),
            requests: HashMap::new(),
            uni: HashMap::new(),
            have_control: false,
            have_encoder: false,
            have_decoder: false,
            peer_max_field_section: None,
            peer_goaway: None,
            max_push_id: None,
            control: None,
            goaway: None,
            next_request: 0,
            events: VecDeque::new(),
            actions: VecDeque::new(),
            fields: FieldList::default(),
            qpack_scratch: qpack::DecodeScratch::new(),
            scratch: Vec::new(),
        }
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// The client's limit on response field sections, if it set one.
    pub fn peer_max_field_section(&self) -> Option<u64> {
        self.peer_max_field_section
    }

    /// Our control stream was opened: its type and SETTINGS go first
    /// (section 6.2.1), with one reserved setting to keep peers honest
    /// (section 7.2.4.1).
    pub fn open_control(&mut self, stream: u64, grease: u64) {
        self.control = Some(stream);
        let mut data = Vec::new();
        frame::write_varint(&mut data, stream_type::CONTROL);
        let reserved = 0x1f * (grease % 1000) + 0x21;
        frame::write_settings(
            &mut data,
            &[
                (
                    setting::MAX_FIELD_SECTION_SIZE,
                    self.config.max_field_section_size as u64,
                ),
                // RFC 9220: clients may open WebSockets as extended CONNECT.
                (setting::ENABLE_CONNECT_PROTOCOL, 1),
                (reserved, grease & 0xffff),
            ],
        );
        self.actions.push_back(Action::Write {
            stream,
            data,
            fin: false,
        });
    }

    /// Section 5.2: stop accepting requests. Streams already seen finish;
    /// later ones are rejected. Returns the GOAWAY identifier.
    pub fn shutdown(&mut self) -> Option<u64> {
        let control = self.control?;
        let id = self.goaway.map_or(self.next_request, |previous| {
            previous.min(self.next_request)
        });
        if self.goaway == Some(id) {
            return Some(id);
        }
        self.goaway = Some(id);
        let mut data = Vec::new();
        frame::write_goaway(&mut data, id);
        self.actions.push_back(Action::Write {
            stream: control,
            data,
            fin: false,
        });
        Some(id)
    }

    /// Whether requests are still running (for a graceful shutdown).
    pub fn active_requests(&self) -> usize {
        self.requests
            .values()
            .filter(|r| r.state.phase != Phase::Done || r.state.announced)
            .count()
    }

    /// The transport closed `stream` for good.
    pub fn forget(&mut self, stream: u64) {
        self.requests.remove(&stream);
        self.uni.remove(&stream);
    }

    /// The handler of a request finished; its state may go once the
    /// transport closes the stream.
    pub fn request_done(&mut self, stream: u64) {
        if let Some(request) = self.requests.get_mut(&stream) {
            request.state.announced = false;
        }
    }

    /// The client no longer wants a response (STOP_SENDING on a request
    /// stream, section 4.1.1); the transport resets our side. A running
    /// handler is cancelled rather than left fetching for nobody. A request
    /// not read yet (STOP_SENDING often travels in the same packet as the
    /// request itself) is never started.
    pub fn on_stop_sending(&mut self, stream: u64, code: u64, now: Instant) -> Result<(), H3Error> {
        // RFC 9114 section 6.2.1: closure of either control stream is fatal.
        if self.control == Some(stream) {
            return Err(H3Error::new(
                code::CLOSED_CRITICAL_STREAM,
                "control stream stopped",
            ));
        }
        if stream & 0x3 != 0 {
            return Ok(()); // only client bidirectional streams carry requests
        }
        self.open_request(stream);
        let request = self.requests.get_mut(&stream).expect("opened");
        if request.state.cancelled {
            return Ok(());
        }
        request.state.phase = Phase::Done;
        request.state.header_started = None;
        self.cancel(stream, code, now)
    }

    /// Marks a request cancelled once, tells a running handler, and spends
    /// from the budget whether or not a handler ran (as HTTP/2 counts every
    /// RST_STREAM): cancelled streams are churn either way.
    fn cancel(&mut self, stream: u64, code: u64, now: Instant) -> Result<(), H3Error> {
        let request = self.requests.get_mut(&stream).expect("known");
        request.state.cancelled = true;
        if request.state.announced {
            self.events.push_back(Event::Reset { stream, code });
        }
        if self.cancels.take(now) {
            Ok(())
        } else {
            Err(H3Error::new(
                code::EXCESSIVE_LOAD,
                "too many cancelled requests",
            ))
        }
    }

    /// Bytes arrived on a client stream; `fin` if it ended there.
    pub fn recv(&mut self, stream: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        self.recv_at(stream, data, fin, Instant::now())
    }

    /// Like [`Connection::recv`], using caller-supplied monotonic `now` for
    /// incomplete-header deadlines and junk-frame rate limiting.
    pub fn recv_at(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
    ) -> Result<(), H3Error> {
        self.recv_inner(stream, data, fin, now, &mut fast::NoFastPath)
    }

    /// Like [`Connection::recv_at`], invoking `on_fast` inline for each new
    /// client `GET`/`HEAD` request ending with its `HEADERS` frame (`fin` at a
    /// frame boundary) that passes full RFC 9114 sections 4.2 and 4.3
    /// validation ([`validate_fast_h3_request`](fast::validate_fast_h3_request)).
    ///
    /// When `on_fast` returns `true`, the caller has answered `stream` inline:
    /// the request transitions to `Done` with no [`Event::Request`] and no
    /// HTTP/1.1 head rebuild. Returning `false` falls through seamlessly to
    /// `fields::to_http1` and [`Event::Request`].
    pub fn recv_at_with_fast_path<F>(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
        on_fast: F,
    ) -> Result<(), H3Error>
    where
        F: FnMut(u64, &FastH3Request<'_>) -> bool,
    {
        self.recv_inner(stream, data, fin, now, &mut fast::WithFastPath(on_fast))
    }

    fn recv_inner<H: fast::FastHook>(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
        fast_path: &mut H,
    ) -> Result<(), H3Error> {
        match stream & 0x3 {
            0x0 => self.recv_request(stream, data, fin, now, fast_path),
            0x2 => self.recv_uni(stream, data, fin, now),
            // Server-initiated IDs never carry client data (QUIC enforces).
            _ => Ok(()),
        }
    }

    /// Earliest deadline by which an incomplete request `HEADERS` frame must
    /// finish (RFC 9114 section 4.1), or `None` when no stream is awaiting
    /// initial headers.
    pub fn next_header_deadline(&self, timeout: Duration) -> Option<Instant> {
        self.requests
            .values()
            .filter(|r| r.state.phase == Phase::Headers)
            .filter_map(|r| r.state.header_started?.checked_add(timeout))
            .min()
    }

    /// Aborts every request stream still awaiting initial `HEADERS` at or past
    /// `timeout` with `H3_REQUEST_INCOMPLETE` (RFC 9114 section 8.1), charging
    /// each timeout against the cancellation budget. Returns the sorted expired
    /// stream IDs, or `H3_EXCESSIVE_LOAD` once the cancel budget runs dry.
    pub fn expire_headers(&mut self, now: Instant, timeout: Duration) -> Result<Vec<u64>, H3Error> {
        let mut expired: Vec<u64> = self
            .requests
            .iter()
            .filter(|(_, r)| {
                r.state.phase == Phase::Headers
                    && r.state
                        .header_started
                        .is_some_and(|started| now.saturating_duration_since(started) >= timeout)
            })
            .map(|(&id, _)| id)
            .collect();
        if expired.is_empty() {
            return Ok(expired);
        }
        expired.sort_unstable();
        for &stream in &expired {
            let request = self.requests.get_mut(&stream).expect("collected above");
            request.state.phase = Phase::Done;
            request.state.header_started = None;
            request.state.cancelled = true;
            self.actions.push_back(Action::Abort {
                stream,
                code: code::REQUEST_INCOMPLETE,
            });
            if !self.cancels.take(now) {
                return Err(H3Error::new(
                    code::EXCESSIVE_LOAD,
                    "too many incomplete requests",
                ));
            }
        }
        Ok(expired)
    }

    /// The client reset its side of a stream (RESET_STREAM).
    pub fn on_reset(&mut self, stream: u64, code: u64, now: Instant) -> Result<(), H3Error> {
        if stream & 0x3 == 0 {
            let was_known = self.requests.contains_key(&stream);
            self.open_request(stream);
            let request = self.requests.get_mut(&stream).expect("opened");
            // After a known request ended, or was already cancelled, a reset
            // of its side changes nothing.
            if request.state.cancelled || (was_known && request.state.phase == Phase::Done) {
                return Ok(());
            }
            let already_aborted = request.state.phase == Phase::Done;
            let announced = request.state.announced;
            request.state.phase = Phase::Done;
            request.state.header_started = None;
            if !announced && !already_aborted {
                // RFC 9114 section 4.1.1: no handler owns this stream, so
                // reset our sending half now to let QUIC reclaim MAX_STREAMS.
                self.actions.push_back(Action::Reset { stream, code });
            }
            return self.cancel(stream, code, now);
        }
        match self.uni.get(&stream) {
            // Sections 6.2.1 and RFC 9204 section 4.2.
            Some(Uni::Control { .. } | Uni::Encoder(_) | Uni::Decoder(_)) => Err(H3Error::new(
                code::CLOSED_CRITICAL_STREAM,
                "critical stream reset",
            )),
            _ => Ok(()),
        }
    }

    /// A request stream's state, created on first sight (data or a cancel).
    fn open_request(&mut self, stream: u64) {
        if !self.requests.contains_key(&stream) {
            let rejected = self.goaway.is_some_and(|id| stream >= id);
            self.next_request = self.next_request.max(stream + 4);
            let phase = if rejected {
                // Section 5.2: after our GOAWAY, nothing new is processed.
                self.actions.push_back(Action::Abort {
                    stream,
                    code: code::REQUEST_REJECTED,
                });
                Phase::Done
            } else {
                Phase::Headers
            };
            self.requests.insert(
                stream,
                RequestStream {
                    frames: FrameReader::default(),
                    state: RequestState {
                        phase,
                        header_started: None,
                        trailers: Vec::new(),
                        announced: false,
                        cancelled: false,
                        seen_tiny_data: false,
                    },
                },
            );
        }
    }

    fn recv_request<H: fast::FastHook>(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
        fast_path: &mut H,
    ) -> Result<(), H3Error> {
        self.open_request(stream);
        let Connection {
            config,
            junk,
            requests,
            events,
            actions,
            fields,
            qpack_scratch,
            scratch,
            ..
        } = self;
        let RequestStream { frames, state } = requests.get_mut(&stream).expect("inserted");
        if state.phase == Phase::Done {
            return Ok(());
        }
        let max_headers = 2 * config.max_field_section_size as u64;
        if state.phase == Phase::Headers {
            // Fast zero-copy path for the common case: a single complete
            // `HEADERS` frame arriving with `fin` on an empty `FrameReader`.
            if fin
                && frames.at_boundary()
                && let Some(payload) = try_parse_single_headers_frame(data, max_headers)
            {
                return handle_initial_headers(
                    stream,
                    payload,
                    true,
                    config.max_field_section_size,
                    state,
                    events,
                    actions,
                    fields,
                    qpack_scratch,
                    scratch,
                    fast_path,
                );
            }
            // Start the read_header clock once on first arrival; never reset on drips.
            state.header_started.get_or_insert(now);
        }
        frames.push(data);
        let too_long = H3Error::new(code::EXCESSIVE_LOAD, "HEADERS frame too large");
        let mut pending_data = Vec::new();
        while let Some(item) = frames.next_ref(max_headers, too_long)? {
            let failure = match item {
                ItemRef::Unknown => {
                    spend_junk(junk, now)?;
                    None
                }
                ItemRef::Frame {
                    ty: kind::HEADERS,
                    payload,
                    at_boundary,
                } => match state.phase {
                    Phase::Headers => {
                        let end_stream = fin && at_boundary;
                        handle_initial_headers(
                            stream,
                            payload,
                            end_stream,
                            config.max_field_section_size,
                            state,
                            events,
                            actions,
                            fields,
                            qpack_scratch,
                            scratch,
                            fast_path,
                        )?;
                        None
                    }
                    Phase::Body {
                        content_length,
                        received,
                    } => {
                        // RFC 9114 section 4.1.2: a trailing HEADERS ends the
                        // body, so Content-Length must already match.
                        if content_length.is_some_and(|n| received != n) {
                            Some(code::MESSAGE_ERROR)
                        } else {
                            match qpack::decode_with_scratch(
                                payload,
                                config.max_field_section_size,
                                fields,
                                qpack_scratch,
                            ) {
                                Err(QpackError::Connection(code, reason)) => {
                                    return Err(H3Error::new(code, reason));
                                }
                                Err(QpackError::TooLarge) => Some(code::MESSAGE_ERROR),
                                Ok(()) => match fields::trailers(fields, &mut state.trailers) {
                                    Ok(()) => {
                                        state.phase = Phase::Trailers;
                                        None
                                    }
                                    Err(_) => Some(code::MESSAGE_ERROR),
                                },
                            }
                        }
                    }
                    // Section 4.1: nothing after the trailers.
                    Phase::Trailers | Phase::Done => {
                        return Err(H3Error::new(
                            code::FRAME_UNEXPECTED,
                            "HEADERS after trailers",
                        ));
                    }
                },
                ItemRef::Frame {
                    ty: kind::PUSH_PROMISE,
                    ..
                } => {
                    return Err(H3Error::new(
                        code::FRAME_UNEXPECTED,
                        "PUSH_PROMISE from a client",
                    ));
                }
                ItemRef::Frame { .. } => {
                    return Err(H3Error::new(
                        code::FRAME_UNEXPECTED,
                        "control frame on a request stream",
                    ));
                }
                ItemRef::Data {
                    payload,
                    frame_len,
                    at_boundary,
                } => match state.phase {
                    Phase::Body {
                        content_length,
                        ref mut received,
                    } => {
                        *received += payload.len() as u64;
                        if content_length.is_some_and(|n| *received > n) {
                            Some(code::MESSAGE_ERROR)
                        } else {
                            if let Some(len) = frame_len {
                                if len == 0 {
                                    spend_junk(junk, now)?;
                                } else if len < TINY_DATA_FRAME && !(fin && at_boundary) {
                                    if state.seen_tiny_data {
                                        spend_junk(junk, now)?;
                                    } else {
                                        state.seen_tiny_data = true;
                                    }
                                }
                            }
                            if !payload.is_empty() {
                                pending_data.extend_from_slice(payload);
                            }
                            None
                        }
                    }
                    Phase::Headers => {
                        return Err(H3Error::new(code::FRAME_UNEXPECTED, "DATA before HEADERS"));
                    }
                    Phase::Trailers | Phase::Done => {
                        return Err(H3Error::new(code::FRAME_UNEXPECTED, "DATA after trailers"));
                    }
                },
            };
            if let Some(code) = failure {
                fail(state, stream, code, events, actions);
                return Ok(());
            }
            if state.phase == Phase::Done {
                return Ok(());
            }
        }
        if !pending_data.is_empty() {
            events.push_back(Event::Data {
                stream,
                data: pending_data,
            });
        }
        if !fin {
            return Ok(());
        }
        if !frames.at_boundary() {
            return Err(H3Error::new(
                code::FRAME_ERROR,
                "stream ended inside a frame",
            ));
        }
        match state.phase {
            Phase::Headers => fail(state, stream, code::REQUEST_INCOMPLETE, events, actions),
            Phase::Body {
                content_length: Some(n),
                received,
            } if n != received => fail(state, stream, code::MESSAGE_ERROR, events, actions),
            Phase::Body { .. } | Phase::Trailers => {
                events.push_back(Event::End {
                    stream,
                    trailers: std::mem::take(&mut state.trailers),
                });
                state.phase = Phase::Done;
            }
            Phase::Done => {}
        }
        Ok(())
    }

    fn recv_uni(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
    ) -> Result<(), H3Error> {
        let entry = self
            .uni
            .entry(stream)
            .or_insert_with(|| Uni::Pending(Vec::new()));
        let Uni::Pending(buf) = entry else {
            return self.feed_uni(stream, data, fin, now);
        };
        buf.extend_from_slice(data);
        let Some((ty, used)) = frame::read_varint(buf) else {
            // Section 6.2: a stream may end before its type; tolerate it.
            return Ok(());
        };
        let rest = buf[used..].to_vec();
        let (seen, next) = match ty {
            stream_type::CONTROL => (
                &mut self.have_control,
                Uni::Control {
                    frames: FrameReader::default(),
                    settings: false,
                },
            ),
            stream_type::QPACK_ENCODER => (&mut self.have_encoder, Uni::Encoder(Vec::new())),
            stream_type::QPACK_DECODER => (&mut self.have_decoder, Uni::Decoder(Vec::new())),
            stream_type::PUSH => {
                return Err(H3Error::new(
                    code::STREAM_CREATION_ERROR,
                    "push stream from a client",
                ));
            }
            _ => {
                // Section 6.2: unknown types (reserved ones too) are not read.
                self.uni.insert(stream, Uni::Ignored);
                self.actions.push_back(Action::StopReading {
                    stream,
                    code: code::STREAM_CREATION_ERROR,
                });
                return Ok(());
            }
        };
        if std::mem::replace(seen, true) {
            return Err(H3Error::new(
                code::STREAM_CREATION_ERROR,
                "second critical stream of one type",
            ));
        }
        self.uni.insert(stream, next);
        self.feed_uni(stream, &rest, fin, now)
    }

    fn feed_uni(
        &mut self,
        stream: u64,
        data: &[u8],
        fin: bool,
        now: Instant,
    ) -> Result<(), H3Error> {
        let closed = H3Error::new(code::CLOSED_CRITICAL_STREAM, "critical stream closed");
        let Connection { uni, junk, .. } = self;
        match uni.get_mut(&stream) {
            Some(Uni::Control { frames, settings }) => {
                frames.push(data);
                let too_long = H3Error::new(code::EXCESSIVE_LOAD, "control frame too large");
                let mut control = Vec::new();
                while let Some(item) = frames.next(MAX_CONTROL_FRAME, too_long)? {
                    let first = !std::mem::replace(settings, true);
                    match item {
                        Item::Frame {
                            ty: kind::SETTINGS, ..
                        } if !first => {
                            return Err(H3Error::new(code::FRAME_UNEXPECTED, "second SETTINGS"));
                        }
                        Item::Frame {
                            ty: kind::SETTINGS,
                            payload,
                        } => control.push((kind::SETTINGS, payload)),
                        // Section 6.2.1: SETTINGS comes first, whatever else arrives.
                        _ if first => {
                            return Err(H3Error::new(
                                code::MISSING_SETTINGS,
                                "control stream without SETTINGS first",
                            ));
                        }
                        Item::Unknown => spend_junk(junk, now)?,
                        Item::Data(_) => {
                            return Err(H3Error::new(
                                code::FRAME_UNEXPECTED,
                                "DATA on the control stream",
                            ));
                        }
                        Item::Frame { ty, payload } => control.push((ty, payload)),
                    }
                }
                for (ty, payload) in control {
                    self.on_control_frame(ty, &payload)?;
                }
                if fin { Err(closed) } else { Ok(()) }
            }
            Some(Uni::Encoder(buf)) => {
                buf.extend_from_slice(data);
                let used = qpack::check_encoder_stream(buf).map_err(qpack_error)?;
                buf.drain(..used);
                if fin { Err(closed) } else { Ok(()) }
            }
            Some(Uni::Decoder(buf)) => {
                buf.extend_from_slice(data);
                let used = qpack::check_decoder_stream(buf).map_err(qpack_error)?;
                buf.drain(..used);
                if fin { Err(closed) } else { Ok(()) }
            }
            Some(Uni::Ignored) | Some(Uni::Pending(_)) | None => Ok(()),
        }
    }

    fn on_control_frame(&mut self, ty: u64, payload: &[u8]) -> Result<(), H3Error> {
        match ty {
            kind::SETTINGS => self.on_settings(payload),
            kind::GOAWAY => {
                // From a client the identifier is a push ID; it may only shrink.
                let id = frame::single_varint(payload)?;
                if self.peer_goaway.is_some_and(|previous| id > previous) {
                    return Err(H3Error::new(code::ID_ERROR, "GOAWAY identifier grew"));
                }
                self.peer_goaway = Some(id);
                self.events.push_back(Event::GoAway { id });
                Ok(())
            }
            kind::MAX_PUSH_ID => {
                let id = frame::single_varint(payload)?;
                if self.max_push_id.is_some_and(|previous| id < previous) {
                    return Err(H3Error::new(code::ID_ERROR, "MAX_PUSH_ID shrank"));
                }
                self.max_push_id = Some(id);
                Ok(())
            }
            // Section 7.2.3: we never promised a push to cancel.
            kind::CANCEL_PUSH => {
                frame::single_varint(payload)?;
                Err(H3Error::new(
                    code::ID_ERROR,
                    "CANCEL_PUSH for a push never promised",
                ))
            }
            _ => Err(H3Error::new(
                code::FRAME_UNEXPECTED,
                "request frame on the control stream",
            )),
        }
    }

    /// Section 7.2.4.
    fn on_settings(&mut self, payload: &[u8]) -> Result<(), H3Error> {
        let mut seen = Vec::new();
        let mut pos = 0;
        while pos < payload.len() {
            let pair = frame::read_varint(&payload[pos..]).and_then(|(id, a)| {
                frame::read_varint(&payload[pos + a..]).map(|(value, b)| (id, value, a + b))
            });
            let Some((id, value, used)) = pair else {
                return Err(H3Error::new(code::FRAME_ERROR, "truncated setting"));
            };
            pos += used;
            if seen.contains(&id) {
                return Err(H3Error::new(code::SETTINGS_ERROR, "duplicate setting"));
            }
            seen.push(id);
            if setting::RESERVED_FROM_HTTP2.contains(&id) {
                return Err(H3Error::new(code::SETTINGS_ERROR, "HTTP/2 setting"));
            }
            if id == setting::MAX_FIELD_SECTION_SIZE {
                self.peer_max_field_section = Some(value);
            }
            // QPACK settings describe the client's decoder; ours never uses
            // the dynamic table, so they change nothing. Unknown and reserved
            // settings (is_reserved) are ignored.
        }
        Ok(())
    }
}

fn spend_junk(junk: &mut Bucket, now: Instant) -> Result<(), H3Error> {
    if junk.take(now) {
        Ok(())
    } else {
        Err(H3Error::new(code::EXCESSIVE_LOAD, "excessive junk frames"))
    }
}

/// If `data` is exactly one complete `HEADERS` frame within `max_headers`,
/// returns its payload slice without copying into `FrameReader`.
fn try_parse_single_headers_frame(data: &[u8], max_headers: u64) -> Option<&[u8]> {
    let (ty, a) = frame::read_varint(data)?;
    if ty != kind::HEADERS {
        return None;
    }
    let (len, b) = frame::read_varint(&data[a..])?;
    if len > max_headers {
        return None;
    }
    let header = a + b;
    let payload_len = usize::try_from(len).ok()?;
    let end = header.checked_add(payload_len)?;
    (end == data.len()).then(|| &data[header..end])
}

#[allow(clippy::too_many_arguments)]
fn handle_initial_headers<H: fast::FastHook>(
    stream: u64,
    payload: &[u8],
    end_stream: bool,
    max_field_section_size: usize,
    request: &mut RequestState,
    events: &mut VecDeque<Event>,
    actions: &mut VecDeque<Action>,
    fields: &mut FieldList,
    qpack_scratch: &mut qpack::DecodeScratch,
    scratch: &mut Vec<u8>,
    fast_path: &mut H,
) -> Result<(), H3Error> {
    match qpack::decode_with_scratch(payload, max_field_section_size, fields, qpack_scratch) {
        Err(QpackError::Connection(code, reason)) => {
            return Err(H3Error::new(code, reason));
        }
        Err(QpackError::TooLarge) => {
            // RFC 9110 section 15.5.20, then stop reading
            // (section 4.1 allows a complete early response).
            let mut data = Vec::with_capacity(16);
            encode_response_lower(431, [(&b"content-length"[..], &b"0"[..])], &mut data);
            actions.push_back(Action::Write {
                stream,
                data,
                fin: true,
            });
            actions.push_back(Action::StopReading {
                stream,
                code: code::NO_ERROR,
            });
            request.phase = Phase::Done;
            request.header_started = None;
            return Ok(());
        }
        Ok(()) => {}
    }
    if H::ENABLED
        && end_stream
        && let Some(fast_req) = fast::validate_fast_h3_request(fields)
        && fast_path.call(stream, &fast_req)
    {
        request.phase = Phase::Done;
        request.header_started = None;
        return Ok(());
    }
    match fields::to_http1(fields, end_stream, true, scratch) {
        Ok(parsed) => {
            request.phase = if end_stream {
                Phase::Done
            } else {
                Phase::Body {
                    content_length: parsed.content_length,
                    received: 0,
                }
            };
            request.header_started = None;
            request.announced = true;
            events.push_back(Event::Request {
                stream,
                request: parsed,
                end_stream,
            });
        }
        // RFC 9114 section 4.1.2: malformed is a stream error.
        Err(_) => fail(request, stream, code::MESSAGE_ERROR, events, actions),
    }
    Ok(())
}

fn fail(
    request: &mut RequestState,
    stream: u64,
    code: u64,
    events: &mut VecDeque<Event>,
    actions: &mut VecDeque<Action>,
) {
    actions.push_back(Action::Abort { stream, code });
    if request.announced && !request.cancelled {
        request.cancelled = true;
        events.push_back(Event::Reset { stream, code });
    }
    request.phase = Phase::Done;
    request.header_started = None;
}

fn qpack_error(error: QpackError) -> H3Error {
    match error {
        QpackError::Connection(code, reason) => H3Error::new(code, reason),
        QpackError::TooLarge => H3Error::new(code::EXCESSIVE_LOAD, "QPACK instruction too large"),
    }
}

/// Formats an HTTP status code into a stack buffer (3 digits for normal
/// 100..=999 codes, up to 5 digits for arbitrary `u16`).
fn format_status(mut status: u16, buf: &mut [u8; 5]) -> &[u8] {
    if (100..=999).contains(&status) {
        buf[0] = b'0' + (status / 100) as u8;
        buf[1] = b'0' + ((status / 10) % 10) as u8;
        buf[2] = b'0' + (status % 10) as u8;
        return &buf[..3];
    }
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (status % 10) as u8;
        status /= 10;
        if status == 0 {
            return &buf[i..];
        }
    }
}

/// RFC 9114 section 4.2 and RFC 9113 section 3.2: connection-specific fields
/// cannot be sent in HTTP/3 responses or trailers (including `te`, which is
/// forbidden in responses and trailers, and `http2-settings`).
fn connection_specific(name: &[u8]) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case(b"te"),
        7 => name.eq_ignore_ascii_case(b"upgrade"),
        10 => name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive"),
        14 => name.eq_ignore_ascii_case(b"http2-settings"),
        16 => name.eq_ignore_ascii_case(b"proxy-connection"),
        17 => name.eq_ignore_ascii_case(b"transfer-encoding"),
        _ => false,
    }
}

/// Fast path of [`connection_specific`] for already-lowercased field names.
fn connection_specific_lower(name: &[u8]) -> bool {
    match name.len() {
        2 => name == b"te",
        7 => name == b"upgrade",
        10 => name == b"connection" || name == b"keep-alive",
        14 => name == b"http2-settings",
        16 => name == b"proxy-connection",
        17 => name == b"transfer-encoding",
        _ => false,
    }
}

/// Encodes an HTTP/3 frame header whose 1-byte type is `ty < 64` and payload
/// length is `len` into `buf` without allocating, returning 2 to 9 bytes
/// (RFC 9114 section 7.1, RFC 9000 section 16).
fn short_frame_header(ty: u64, len: usize, buf: &mut [u8; 9]) -> &[u8] {
    debug_assert!(ty < 64);
    buf[0] = ty as u8;
    let value = len as u64;
    match value {
        0..64 => {
            buf[1] = value as u8;
            &buf[..2]
        }
        64..16_384 => {
            buf[1..3].copy_from_slice(&(value as u16 | 0x4000).to_be_bytes());
            &buf[..3]
        }
        16_384..1_073_741_824 => {
            buf[1..5].copy_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
            &buf[..5]
        }
        _ => {
            buf[1..9].copy_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
            &buf[..9]
        }
    }
}

/// Encodes a HEADERS frame directly into `out` without allocating an
/// intermediate field-section `Vec`.
fn write_headers_in_place(out: &mut Vec<u8>, encode_section: impl FnOnce(&mut Vec<u8>)) {
    const PLACEHOLDER: usize = 3; // covers 64..16_384 byte sections with zero shift
    let base = out.len();
    out.extend_from_slice(&[0; PLACEHOLDER]);
    let payload_start = base + PLACEHOLDER;
    encode_section(out);
    let section_len = out.len() - payload_start;
    let mut hdr_buf = [0u8; 9];
    let hdr = short_frame_header(kind::HEADERS, section_len, &mut hdr_buf);
    match hdr.len().cmp(&PLACEHOLDER) {
        std::cmp::Ordering::Equal => {
            out[base..base + PLACEHOLDER].copy_from_slice(hdr);
        }
        std::cmp::Ordering::Less => {
            let new_start = base + hdr.len();
            out.copy_within(payload_start.., new_start);
            out.truncate(new_start + section_len);
            out[base..new_start].copy_from_slice(hdr);
        }
        std::cmp::Ordering::Greater => {
            let extra = hdr.len() - PLACEHOLDER;
            let end = out.len();
            out.resize(end + extra, 0);
            out.copy_within(payload_start..end, base + hdr.len());
            out[base..base + hdr.len()].copy_from_slice(hdr);
        }
    }
}

enum FieldName<'f> {
    Borrowed(&'f [u8]),
    Lower(std::ops::Range<usize>),
}

impl<'f> FieldName<'f> {
    fn resolve<'a>(&'a self, lower_buf: &'a [u8]) -> &'a [u8]
    where
        'f: 'a,
    {
        match self {
            FieldName::Borrowed(s) => s,
            FieldName::Lower(range) => &lower_buf[range.clone()],
        }
    }
}

fn collect_lowercased<'f>(
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    lower_buf: &mut Vec<u8>,
    entries: &mut Vec<(FieldName<'f>, &'f [u8])>,
) {
    for (name, value) in fields {
        if connection_specific(name) {
            continue;
        }
        let key = if name.iter().any(u8::is_ascii_uppercase) {
            let start = lower_buf.len();
            lower_buf.extend(name.iter().map(u8::to_ascii_lowercase));
            FieldName::Lower(start..lower_buf.len())
        } else {
            FieldName::Borrowed(name)
        };
        entries.push((key, crate::h1::head::trim_ows(value)));
    }
}

/// A response's HEADERS frame: `:status`, then `fields` minus the
/// connection-specific ones, names lowercased (section 4.2).
pub fn encode_response<'f>(
    status: u16,
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) {
    let mut status_buf = [0u8; 5];
    let status_bytes = format_status(status, &mut status_buf);
    let mut lower_buf = Vec::new();
    let mut entries = Vec::new();
    collect_lowercased(fields, &mut lower_buf, &mut entries);
    write_headers_in_place(out, |buf| {
        qpack::encode(
            std::iter::once((&b":status"[..], status_bytes))
                .chain(entries.iter().map(|(n, v)| (n.resolve(&lower_buf), *v))),
            buf,
        );
    });
}

/// Like [`encode_response`], when every field name in `fields` is already
/// lowercase ASCII (section 4.2). Allocates nothing when `out` has capacity.
pub fn encode_response_lower<'f>(
    status: u16,
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) {
    let mut status_buf = [0u8; 5];
    let status_bytes = format_status(status, &mut status_buf);
    write_headers_in_place(out, |buf| {
        qpack::encode(
            std::iter::once((&b":status"[..], status_bytes)).chain(
                fields
                    .into_iter()
                    .filter(|(name, _)| {
                        debug_assert!(
                            !name.iter().any(u8::is_ascii_uppercase),
                            "encode_response_lower requires lowercase ASCII field names"
                        );
                        !connection_specific_lower(name)
                    })
                    .map(|(n, v)| -> (&[u8], &[u8]) { (n, crate::h1::head::trim_ows(v)) }),
            ),
            buf,
        );
    });
}

/// Computes the RFC 9114 section 4.2.2 uncompressed field-section size of a
/// response encoded by [`encode_response_lower`] so callers can enforce the
/// peer's `SETTINGS_MAX_FIELD_SECTION_SIZE`.
pub fn response_field_section_size<'f>(
    status: u16,
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
) -> usize {
    let mut status_buf = [0u8; 5];
    let status_bytes = format_status(status, &mut status_buf);
    let mut size = b":status".len() + status_bytes.len() + 32;
    for (name, value) in fields {
        if connection_specific_lower(name) {
            continue;
        }
        size = size
            .saturating_add(name.len())
            .saturating_add(crate::h1::head::trim_ows(value).len())
            .saturating_add(32);
    }
    size
}

/// Computes the RFC 9114 section 4.2.2 uncompressed field-section size of
/// trailers encoded by [`encode_trailers_lower`].
pub fn trailers_field_section_size<'f>(
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
) -> usize {
    let mut size = 0usize;
    for (name, value) in fields {
        if connection_specific_lower(name) {
            continue;
        }
        size = size
            .saturating_add(name.len())
            .saturating_add(crate::h1::head::trim_ows(value).len())
            .saturating_add(32);
    }
    size
}

/// A trailing HEADERS frame (no pseudo-header fields).
pub fn encode_trailers<'f>(
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) {
    let mut lower_buf = Vec::new();
    let mut entries = Vec::new();
    collect_lowercased(fields, &mut lower_buf, &mut entries);
    write_headers_in_place(out, |buf| {
        qpack::encode(
            entries.iter().map(|(n, v)| (n.resolve(&lower_buf), *v)),
            buf,
        );
    });
}

/// Like [`encode_trailers`], when every field name in `fields` is already
/// lowercase ASCII. Allocates nothing when `out` has capacity.
pub fn encode_trailers_lower<'f>(
    fields: impl IntoIterator<Item = (&'f [u8], &'f [u8])>,
    out: &mut Vec<u8>,
) {
    write_headers_in_place(out, |buf| {
        qpack::encode(
            fields
                .into_iter()
                .filter(|(name, _)| {
                    debug_assert!(
                        !name.iter().any(u8::is_ascii_uppercase),
                        "encode_trailers_lower requires lowercase ASCII field names"
                    );
                    !connection_specific_lower(name)
                })
                .map(|(n, v)| -> (&[u8], &[u8]) { (n, crate::h1::head::trim_ows(v)) }),
            buf,
        );
    });
}

/// Encodes the 2 to 9 byte header of a DATA frame carrying `len` bytes into
/// `buf` without allocating.
pub fn data_header_bytes(len: usize, buf: &mut [u8; 9]) -> &[u8] {
    short_frame_header(kind::DATA, len, buf)
}

/// The header of a DATA frame carrying `len` bytes.
pub fn data_header(len: usize, out: &mut Vec<u8>) {
    let mut hdr = [0u8; 9];
    out.extend_from_slice(data_header_bytes(len, &mut hdr));
}

#[cfg(test)]
mod tests;
