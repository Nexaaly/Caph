//! HTTP/2 to upstreams (gRPC above all): pooled connections that multiplex
//! many requests, each run by one driver task around the sans-IO
//! [`caph_http::h2::client::Connection`].
//!
//! - [`H2Conn`]: one connection. Its protocol state sits behind a mutex that
//!   the driver task (socket I/O, dispatching events) and the requests on it
//!   (open a stream, queue body, return credit) share. A connection is pooled
//!   per worker thread (`upstream.rs`), so the lock is uncontended; and since
//!   opening a stream answers at once, a full connection sends the request on
//!   to the next one or a new one.
//! - [`stream`]: one request's side (upload, response head, response body).
//! - [`exchange`]: the `proxy` flow for an HTTP/2 upstream.
//!
//! A new connection is only used once the server's SETTINGS arrived (RFC
//! 9113 section 3.4), so its stream limit is known before the first request.
//! GOAWAY stops new streams while the open ones finish; an idle connection
//! closes after the route's `keepalive`. A request's changes wake the driver
//! through the waker it left in the shared state; both sides touch it under
//! the one lock, so no wakeup is lost.

pub mod exchange;
pub mod stream;

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::Duration,
};

use caph_http::{
    h2::{
        ErrorCode,
        client::{Config, Connection, Event},
    },
    hpack::FieldList,
    io::{poll_read_buf, read_buf, shutdown, write_all},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Notify,
    time::Sleep,
};

pub use stream::H2Stream;

use crate::{
    headers::RequestSink,
    upconn::UpstreamStream,
    upstream::{ConnectError, Upstream},
};

/// Output we let pile up before we stop reading, so an upstream that does
/// not read cannot make us buffer without bound.
const OUTPUT_HIGH_WATER: usize = 256 * 1024;
/// Total pending outbound bytes (driver + sans-IO connection) above which
/// [`H2Conn::open`] refuses new streams until writes drain.
const MAX_PENDING_OUTPUT: usize = 2 * OUTPUT_HIGH_WATER;
/// Maximum buffered 1xx informational responses per stream before excess
/// interims are dropped (RFC 9110 section 15.2).
const MAX_INTERIM: usize = 8;

/// Header fields as owned pairs, as the client connection reports them.
pub type FieldVec = Vec<(Vec<u8>, Vec<u8>)>;

pub struct H2Conn {
    inner: Mutex<Inner>,
    label: Arc<str>,
}

struct Inner {
    conn: Connection,
    streams: HashMap<u32, Slot>,
    /// Output bytes currently owned by `Driver::out` awaiting socket writes.
    pending_out: usize,
    /// The driver's waker: every change a request makes wakes it.
    waker: Option<Waker>,
    /// Something changed since the driver last looked.
    dirty: bool,
    /// The server sent GOAWAY, or we did (idle): no new streams.
    goaway: bool,
    /// The driver ended: nothing is written or read any more.
    closed: bool,
}

/// What the driver has received for one stream, until its request takes it.
#[derive(Default)]
struct Slot {
    interim: VecDeque<(u16, FieldVec)>,
    head: Option<Head>,
    chunks: VecDeque<Vec<u8>>,
    ended: bool,
    trailers: FieldVec,
    ending: Option<Ending>,
    /// Request bytes queued in the connection, not yet on the wire.
    queued: usize,
    wake: Arc<Wake>,
}

/// A final response head.
#[derive(Debug)]
pub struct Head {
    pub status: u16,
    pub fields: FieldVec,
    /// No body follows: the head ended the stream.
    pub end: bool,
}

/// Why a stream ended before its response did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// RST_STREAM (either side), or refused by GOAWAY (as REFUSED_STREAM).
    Reset(ErrorCode),
    /// The connection closed or failed.
    Lost,
}

#[derive(Default)]
struct Wake {
    /// A response head, body, end or reset arrived.
    ready: Notify,
    /// Queued request bytes went out, or the stream ended.
    drained: Notify,
}

impl Inner {
    /// Marks a change and wakes the driver.
    fn changed(&mut self) {
        self.dirty = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// Where a request's fields go: builds the HTTP/2 field list from the head
/// `headers.rs` writes. `Host` becomes `:authority` (RFC 9113 section
/// 8.3.1); connection-specific fields are dropped (section 8.2.2); names are
/// lowercased (section 8.2.1).
pub struct RequestFields {
    method: Vec<u8>,
    path: Vec<u8>,
    authority: Vec<u8>,
    regular: FieldList,
    /// Forward `te: trailers`, which gRPC servers expect.
    pub te_trailers: bool,
    name: Vec<u8>,
}

impl RequestFields {
    pub fn new() -> RequestFields {
        RequestFields {
            method: Vec::new(),
            path: Vec::new(),
            authority: Vec::new(),
            regular: FieldList::default(),
            te_trailers: false,
            name: Vec::new(),
        }
    }

    /// The complete list for an upstream reached over `scheme`, pseudo-header
    /// fields first (section 8.3).
    pub fn build(&self, scheme: &[u8]) -> FieldList {
        let mut fields = FieldList::default();
        fields.push(b":method", &self.method);
        fields.push(b":scheme", scheme);
        fields.push(b":authority", &self.authority);
        fields.push(b":path", &self.path);
        for (name, value) in self.regular.iter() {
            fields.push(name, value);
        }
        if self.te_trailers {
            fields.push(b"te", b"trailers");
        }
        fields
    }
}

impl Default for RequestFields {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::downstream::FieldSink for RequestFields {
    fn field(&mut self, name: &[u8], value: &[u8]) {
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case(b"host") {
            self.authority = value.to_vec();
            return;
        }
        let connection_specific = [
            &b"connection"[..],
            b"keep-alive",
            b"proxy-connection",
            b"transfer-encoding",
            b"upgrade",
            b"te",
        ]
        .iter()
        .any(|c| name.eq_ignore_ascii_case(c));
        if connection_specific {
            return;
        }
        self.name.clear();
        self.name.extend(name.iter().map(u8::to_ascii_lowercase));
        self.regular.push(&self.name, value);
    }
}

impl RequestSink for RequestFields {
    fn request_line(&mut self, method: &[u8], target: &[u8]) {
        self.method = method.to_vec();
        self.path = target.to_vec();
    }

    fn framing(&mut self, framing: caph_http::h1::Framing) {
        // DATA frames carry the body; a known length is still announced
        // (section 8.1.1), a chunked one is simply streamed.
        if let caph_http::h1::Framing::Length(n) = framing {
            self.regular
                .push(b"content-length", n.to_string().as_bytes());
        }
    }

    fn websocket(&mut self) {}

    fn end(&mut self) {}
}

impl H2Conn {
    /// Connects to `upstream` (TLS with ALPN `h2` for https://), sends the
    /// preface and waits, within `timeout`, for the server's SETTINGS; the
    /// driver then runs on this thread's runtime until the connection ends.
    pub async fn connect(
        upstream: &Upstream,
        timeout: Duration,
        idle: Duration,
        keepalive: Duration,
    ) -> Result<Arc<H2Conn>, ConnectError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut io = upstream.connect(timeout).await?;
        let mut conn = Connection::new(Config::default());
        let handshake = async {
            write_all(&mut io, &conn.take_output())
                .await
                .map_err(ConnectError::Io)?;
            caph_http::io::flush(&mut io)
                .await
                .map_err(ConnectError::Io)?;
            let mut input = Vec::with_capacity(16 * 1024);
            while !conn.is_ready() {
                let n = read_buf(&mut io, &mut input)
                    .await
                    .map_err(ConnectError::Io)?;
                if n == 0 {
                    return Err(ConnectError::Protocol(
                        "it closed the connection instead of answering the HTTP/2 preface".into(),
                    ));
                }
                let used = conn.recv(&input).map_err(|e| {
                    ConnectError::Protocol(format!(
                        "it did not answer the HTTP/2 preface ({}: {})",
                        e.code, e.reason
                    ))
                })?;
                input.drain(..used);
            }
            Ok(input)
        };
        let input = match tokio::time::timeout_at(deadline, handshake).await {
            Ok(result) => result?,
            Err(_) => return Err(ConnectError::Timeout),
        };
        let h2 = Arc::new(H2Conn {
            inner: Mutex::new(Inner {
                conn,
                streams: HashMap::new(),
                pending_out: 0,
                waker: None,
                dirty: true,
                goaway: false,
                closed: false,
            }),
            label: Arc::clone(&upstream.label),
        });
        let driver = Driver {
            h2: Arc::clone(&h2),
            io,
            input,
            out: Vec::with_capacity(16 * 1024),
            idle,
            keepalive,
            idle_timer: Box::pin(tokio::time::sleep(keepalive)),
            write_timer: None,
            eof: false,
        };
        tokio::spawn(driver.run());
        Ok(h2)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes no new streams and closes once the open ones finish (GOAWAY).
    pub fn shutdown(&self) {
        let mut inner = self.lock();
        if !inner.goaway {
            inner.goaway = true;
            inner.conn.shutdown();
            inner.changed();
        }
    }

    /// Whether it can still take new streams.
    pub fn is_usable(&self) -> bool {
        let inner = self.lock();
        !inner.closed && !inner.goaway && inner.conn.failure().is_none()
    }
}

/// Outcome of attempting to open a request stream on a pooled connection.
pub enum Open {
    Stream(H2Stream),
    /// Connection is full, going away, or closed: try another or dial one.
    Full,
    /// The request fields themselves are invalid for HTTP/2: dialing a new
    /// connection would fail the same way.
    Invalid,
}

impl H2Conn {
    /// Opens a stream for a request, or reports why this connection could not.
    pub fn open(self: &Arc<Self>, fields: &FieldList, end_stream: bool) -> Open {
        let mut inner = self.lock();
        if inner.closed || inner.goaway {
            return Open::Full;
        }
        if inner.pending_out.saturating_add(inner.conn.output().len()) >= MAX_PENDING_OUTPUT {
            return Open::Full;
        }
        let id = match inner.conn.open(fields, end_stream) {
            Ok(id) => id,
            Err(caph_http::h2::client::OpenError::InvalidFields(why)) => {
                caph_obs::warn!("an HTTP/2 request to {} was not valid: {why}", self.label);
                return Open::Invalid;
            }
            Err(caph_http::h2::client::OpenError::ConcurrentLimit) => {
                // RFC 9113 section 6.5.2: a server advertising
                // MAX_CONCURRENT_STREAMS = 0 accepts no streams; retire the
                // connection so it does not accumulate in the pool.
                if inner.conn.open_streams() == 0 {
                    inner.goaway = true;
                    inner.conn.shutdown();
                    inner.changed();
                }
                return Open::Full;
            }
            Err(
                caph_http::h2::client::OpenError::GoAway
                | caph_http::h2::client::OpenError::Exhausted
                | caph_http::h2::client::OpenError::Failed,
            ) => {
                inner.goaway = true;
                inner.conn.shutdown();
                inner.changed();
                return Open::Full;
            }
        };
        let wake = Arc::new(Wake::default());
        inner.streams.insert(
            id,
            Slot {
                wake: Arc::clone(&wake),
                ..Slot::default()
            },
        );
        inner.changed();
        Open::Stream(H2Stream::new(Arc::clone(self), id, wake))
    }
}

struct Driver<S = UpstreamStream> {
    h2: Arc<H2Conn>,
    io: S,
    input: Vec<u8>,
    /// Output taken from the connection, being written.
    out: Vec<u8>,
    /// Streaming write-stall bound for active connections.
    idle: Duration,
    /// Idle lifetime for an empty pooled connection.
    keepalive: Duration,
    idle_timer: Pin<Box<Sleep>>,
    /// Bounds how long pending output/flush may stall (`bool` = closing).
    write_timer: Option<(bool, Pin<Box<Sleep>>)>,
    /// True once the upstream cleanly closed its write half (`Ok(0)`).
    eof: bool,
}

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<S> Driver<S> {
    /// Marks the connection gone and tells every request still waiting.
    /// Idempotent so both normal exit and `Drop` (panic/cancel) can call it.
    fn close(&self) {
        let mut inner = self.h2.lock();
        if inner.closed {
            return;
        }
        inner.closed = true;
        inner.pending_out = 0;
        if let Some(error) = inner.conn.failure() {
            // We ended the connection because the upstream broke HTTP/2.
            caph_obs::trace::anomaly(
                caph_obs::trace::Blame::Peer,
                &format!(
                    "h2 upstream: we sent GOAWAY {} ({})",
                    error.code, error.reason
                ),
                &format!("upstream {}", self.h2.label),
                Some(inner.conn.trace()),
            );
        }
        for slot in inner.streams.values_mut() {
            if slot.ending.is_none() {
                slot.ending = Some(Ending::Lost);
            }
            slot.wake.ready.notify_one();
            slot.wake.drained.notify_one();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    async fn run(mut self) {
        std::future::poll_fn(|cx| self.poll(cx)).await;
        self.close();
        let _ = tokio::time::timeout(Duration::from_secs(5), shutdown(&mut self.io)).await;
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            let mut progress = false;
            let finished;
            {
                let mut inner = self.h2.lock();
                inner.dirty = false;
                // Stop framing new request DATA once `self.out` reaches
                // `OUTPUT_HIGH_WATER` (or after clean upstream EOF) so stalled
                // sockets backpressure active uploads instead of draining
                // `stream.pending` into `self.out`.
                if !self.eof && self.out.len() + inner.conn.output().len() < OUTPUT_HIGH_WATER {
                    inner.conn.flush();
                }
                while let Some(event) = inner.conn.poll_event() {
                    dispatch(&mut inner, event);
                    progress = true;
                }
                if inner.streams.is_empty() && !inner.goaway {
                    if self.idle_timer.as_mut().poll(cx).is_ready() {
                        // Idle past keepalive: say goodbye, then close.
                        inner.goaway = true;
                        inner.conn.shutdown();
                        progress = true;
                    }
                } else if !inner.streams.is_empty() {
                    let now = tokio::time::Instant::now();
                    let deadline = now
                        .checked_add(self.keepalive)
                        .unwrap_or_else(|| now + Duration::from_secs(365 * 86_400));
                    self.idle_timer.as_mut().reset(deadline);
                }
                // Always absorb pending output from `conn` (including GOAWAY
                // and RST_STREAM queued while `self.out` was partially full)
                // so closing never drops frames on the floor (RFC 9113 §6.8).
                let pending = inner.conn.output();
                if !pending.is_empty() {
                    if self.out.is_empty() {
                        std::mem::swap(&mut self.out, pending);
                    } else {
                        self.out.extend_from_slice(pending);
                        pending.clear();
                    }
                }
                inner.pending_out = self.out.len();
                finished = self.eof
                    || inner.conn.failure().is_some()
                    || (inner.goaway && inner.streams.is_empty());
            }

            let mut wrote = false;
            while !self.out.is_empty() {
                match Pin::new(&mut self.io).poll_write(cx, &self.out) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(n)) => {
                        self.out.drain(..n);
                        wrote = true;
                    }
                    Poll::Pending => break,
                }
            }
            if wrote {
                self.write_timer = None;
                progress = true;
            }
            let mut flush_pending = false;
            if self.out.is_empty() {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(())) => {
                        self.write_timer = None;
                        if finished {
                            // Re-check under the lock so frames queued while
                            // writing/flushing still leave before close.
                            let mut inner = self.h2.lock();
                            inner.pending_out = 0;
                            if inner.conn.output().is_empty() {
                                return Poll::Ready(());
                            }
                            drop(inner);
                            continue;
                        }
                    }
                    Poll::Pending => flush_pending = true,
                }
            }
            if !self.out.is_empty() || flush_pending {
                let wait = if finished {
                    self.idle.min(Duration::from_secs(5))
                } else {
                    self.idle
                };
                if self
                    .write_timer
                    .as_ref()
                    .is_some_and(|(closing, _)| *closing != finished)
                {
                    self.write_timer = None;
                }
                let (_, timer) = self
                    .write_timer
                    .get_or_insert_with(|| (finished, Box::pin(tokio::time::sleep(wait))));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }

            let wants_read =
                !self.eof && self.out.len() < OUTPUT_HIGH_WATER && self.h2.lock().conn.wants_read();
            if wants_read {
                match poll_read_buf(Pin::new(&mut self.io), cx, &mut self.input) {
                    Poll::Ready(Ok(0)) => {
                        // RFC 8446 section 6.1 / RFC 9113 section 6.8: stop
                        // reading on clean peer EOF, reject new streams, and
                        // still flush queued control frames (GOAWAY/RST_STREAM)
                        // under `write_timer` before closing.
                        self.eof = true;
                        self.h2.lock().goaway = true;
                        progress = true;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(_)) => {
                        let mut inner = self.h2.lock();
                        // On a connection error the connection has queued
                        // GOAWAY and reset every stream; the loop writes it.
                        if let Ok(used) = inner.conn.recv(&self.input) {
                            self.input.drain(..used);
                        } else {
                            self.input.clear();
                        }
                        if self.input.capacity() - self.input.len() < 16 * 1024 {
                            self.input.reserve(32 * 1024);
                        }
                        progress = true;
                    }
                    Poll::Pending => {}
                }
            }

            if !progress {
                let mut inner = self.h2.lock();
                inner.pending_out = self.out.len();
                if inner.dirty {
                    continue;
                }
                inner.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
    }
}

/// Hands one protocol event to the request it belongs to.
fn dispatch(inner: &mut Inner, event: Event) {
    match event {
        Event::Interim {
            stream,
            status,
            fields,
        } => {
            if let Some(slot) = inner.streams.get_mut(&stream)
                && slot.interim.len() < MAX_INTERIM
            {
                slot.interim.push_back((status, fields));
                slot.wake.ready.notify_one();
            }
        }
        Event::Response {
            stream,
            status,
            fields,
            end_stream,
        } => {
            if let Some(slot) = inner.streams.get_mut(&stream) {
                slot.head = Some(Head {
                    status,
                    fields,
                    end: end_stream,
                });
                slot.ended |= end_stream;
                slot.wake.ready.notify_one();
            }
        }
        Event::Data { stream, data } => {
            if let Some(slot) = inner.streams.get_mut(&stream) {
                slot.chunks.push_back(data);
                slot.wake.ready.notify_one();
            }
        }
        Event::End { stream, trailers } => {
            if let Some(slot) = inner.streams.get_mut(&stream) {
                slot.ended = true;
                slot.trailers = trailers;
                slot.wake.ready.notify_one();
            }
        }
        Event::Reset { stream, code } => {
            if let Some(slot) = inner.streams.get_mut(&stream) {
                slot.ending.get_or_insert(Ending::Reset(code));
                slot.wake.ready.notify_one();
                slot.wake.drained.notify_one();
            }
        }
        Event::GoAway { last_stream, code } => {
            caph_obs::debug!(
                "upstream sent GOAWAY ({code}); streams above {last_stream} were refused"
            );
            inner.goaway = true;
        }
        Event::Drained { stream, bytes } => {
            if let Some(slot) = inner.streams.get_mut(&stream) {
                slot.queued = slot.queued.saturating_sub(bytes);
                slot.wake.drained.notify_one();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use caph_http::h2::{frame, setting};
    use tokio::io::ReadBuf;

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct ThrottledState {
        inbound_eof: bool,
        read_waker: Option<Waker>,
        written: Vec<u8>,
        write_budget: Option<usize>,
        write_waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct ThrottledHandle(Arc<Mutex<ThrottledState>>);

    impl ThrottledHandle {
        fn close_input(&self) {
            let mut state = self.0.lock().unwrap();
            state.inbound_eof = true;
            if let Some(waker) = state.read_waker.take() {
                waker.wake();
            }
        }

        fn set_write_budget(&self, budget: Option<usize>) {
            let mut state = self.0.lock().unwrap();
            state.write_budget = budget;
            if let Some(waker) = state.write_waker.take() {
                waker.wake();
            }
        }

        fn written(&self) -> Vec<u8> {
            self.0.lock().unwrap().written.clone()
        }
    }

    struct ThrottledStream(Arc<Mutex<ThrottledState>>);

    fn throttled(write_budget: Option<usize>) -> (ThrottledStream, ThrottledHandle) {
        let state = Arc::new(Mutex::new(ThrottledState {
            inbound_eof: false,
            read_waker: None,
            written: Vec::new(),
            write_budget,
            write_waker: None,
        }));
        (ThrottledStream(Arc::clone(&state)), ThrottledHandle(state))
    }

    impl AsyncRead for ThrottledStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut state = self.0.lock().unwrap();
            if state.inbound_eof {
                return Poll::Ready(Ok(()));
            }
            state.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for ThrottledStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.0.lock().unwrap();
            let allowed = match state.write_budget {
                None => buf.len(),
                Some(0) => {
                    state.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ref mut left) => {
                    let n = (*left).min(buf.len());
                    *left -= n;
                    n
                }
            };
            state.written.extend_from_slice(&buf[..allowed]);
            Poll::Ready(Ok(allowed))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn ready_conn(
        settings: &[(u16, u32)],
        idle: Duration,
        keepalive: Duration,
        write_budget: Option<usize>,
    ) -> (Arc<H2Conn>, Driver<ThrottledStream>, ThrottledHandle) {
        let mut conn = Connection::new(Config::default());
        let _ = conn.take_output(); // preface already sent during handshake
        let mut server_settings = Vec::new();
        frame::settings(&mut server_settings, settings);
        let used = conn.recv(&server_settings).unwrap();
        assert_eq!(used, server_settings.len());
        assert!(conn.is_ready());
        let h2 = Arc::new(H2Conn {
            inner: Mutex::new(Inner {
                conn,
                streams: HashMap::new(),
                pending_out: 0,
                waker: None,
                dirty: true,
                goaway: false,
                closed: false,
            }),
            label: Arc::from("mock-h2"),
        });
        let (io, handle) = throttled(write_budget);
        let driver = Driver {
            h2: Arc::clone(&h2),
            io,
            input: Vec::with_capacity(16 * 1024),
            out: Vec::with_capacity(16 * 1024),
            idle,
            keepalive,
            idle_timer: Box::pin(tokio::time::sleep(keepalive)),
            write_timer: None,
            eof: false,
        };
        (h2, driver, handle)
    }

    fn get_fields() -> FieldList {
        let mut fields = FieldList::default();
        fields.push(b":method", b"GET");
        fields.push(b":scheme", b"http");
        fields.push(b":authority", b"upstream.test");
        fields.push(b":path", b"/");
        fields
    }

    fn parse_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while bytes.len() >= frame::HEADER_LEN {
            let h = frame::FrameHeader::parse(bytes[..frame::HEADER_LEN].try_into().unwrap());
            let end = frame::HEADER_LEN + h.length as usize;
            if end > bytes.len() {
                break;
            }
            frames.push((
                h.kind,
                h.flags,
                h.stream,
                bytes[frame::HEADER_LEN..end].to_vec(),
            ));
            bytes = &bytes[end..];
        }
        frames
    }

    fn frame_kinds(bytes: &[u8]) -> Vec<u8> {
        parse_frames(bytes)
            .into_iter()
            .map(|(kind, _, _, _)| kind)
            .collect()
    }

    #[test]
    fn shutdown_flushes_goaway_even_when_driver_out_is_partially_full() {
        block_on(async {
            // `conn.output()` already contains the 9-byte SETTINGS ACK; limit
            // writes to 4 bytes so `Driver::out` stays non-empty while
            // `H2Conn::shutdown()` queues GOAWAY into `inner.conn.output()`,
            // and clean peer EOF (`Ok(0)`) arrives before writes unblock.
            let (h2, driver, peer) =
                ready_conn(&[], Duration::from_secs(5), Duration::from_secs(5), Some(4));
            let task = tokio::spawn(driver.run());
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(peer.written().len(), 4);

            h2.shutdown();
            peer.close_input();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!h2.is_usable());
            peer.set_write_budget(None);

            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("driver exits cleanly after flushing GOAWAY")
                .unwrap();
            let kinds = frame_kinds(&peer.written());
            assert!(
                kinds.contains(&frame::GOAWAY),
                "expected GOAWAY to flush after partial self.out + peer EOF, got {kinds:?}"
            );
        });
    }

    #[test]
    fn dropping_driver_marks_connection_unusable_and_wakes_waiters() {
        block_on(async {
            let (h2, driver, _peer) =
                ready_conn(&[], Duration::from_secs(5), Duration::from_secs(5), None);
            let task = tokio::spawn(driver.run());
            let Open::Stream(stream) = h2.open(&get_fields(), true) else {
                panic!("expected stream");
            };
            let waiter = tokio::spawn(async move {
                stream
                    .head(tokio::time::Instant::now() + Duration::from_secs(5))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            task.abort();
            let _ = task.await;

            assert!(
                !h2.is_usable(),
                "Drop on Driver must mark H2Conn closed/unusable"
            );
            let res = tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("waiter must wake immediately when Driver drops")
                .unwrap();
            assert!(matches!(res, Err(Some(Ending::Lost))));
        });
    }

    #[test]
    fn interims_are_capped_and_head_respects_expired_deadline() {
        block_on(async {
            let (h2, _driver, _peer) =
                ready_conn(&[], Duration::from_secs(5), Duration::from_secs(5), None);
            let Open::Stream(stream) = h2.open(&get_fields(), true) else {
                panic!("expected stream");
            };
            {
                let mut inner = h2.lock();
                for _ in 0..(MAX_INTERIM + 10) {
                    dispatch(
                        &mut inner,
                        Event::Interim {
                            stream: 1,
                            status: 103,
                            fields: Vec::new(),
                        },
                    );
                }
                assert_eq!(inner.streams[&1].interim.len(), MAX_INTERIM);
            }
            let past = tokio::time::Instant::now() - Duration::from_millis(1);
            assert!(matches!(stream.head(past).await, Err(None)));
        });
    }

    #[test]
    fn zero_max_streams_retires_conn_and_write_stall_uses_idle_not_keepalive() {
        block_on(async {
            let (h2, _driver, _peer) = ready_conn(
                &[(setting::MAX_CONCURRENT_STREAMS, 0)],
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
            );
            assert!(matches!(h2.open(&get_fields(), true), Open::Full));
            assert!(
                !h2.is_usable(),
                "zero-capacity H2Conn must retire instead of accumulating in the pool"
            );

            // Short keepalive (50ms) with longer idle (1s): active streaming
            // connection must NOT be killed by keepalive.
            let (h2, driver, _peer) = ready_conn(
                &[],
                Duration::from_secs(1),
                Duration::from_millis(50),
                Some(0),
            );
            let task = tokio::spawn(driver.run());
            let Open::Stream(_stream) = h2.open(&get_fields(), true) else {
                panic!("expected stream");
            };
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(
                h2.is_usable() && !task.is_finished(),
                "keepalive must not close an active stream whose idle timeout has not elapsed"
            );
            task.abort();
            let _ = task.await;

            // Long keepalive (5s) with short idle (150ms): permanently stalled
            // write socket with an active stream closes on idle `write_timer`.
            let (h2, driver, _peer) = ready_conn(
                &[],
                Duration::from_millis(150),
                Duration::from_secs(5),
                Some(0),
            );
            let task = tokio::spawn(driver.run());
            let Open::Stream(stream) = h2.open(&get_fields(), true) else {
                panic!("expected stream");
            };
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("stalled active driver must close on idle write_timer")
                .unwrap();
            assert!(!h2.is_usable());
            assert!(matches!(
                stream
                    .head(tokio::time::Instant::now() + Duration::from_secs(1))
                    .await,
                Err(Some(Ending::Lost))
            ));
        });
    }

    #[test]
    fn stalled_upload_is_backpressured_at_output_high_water() {
        use crate::downstream::BodySink;

        block_on(async {
            // Wide-open 4 MiB H2 windows so only socket backpressure can bound
            // how much upload data the driver buffers in `self.out`.
            let (h2, driver, peer) = ready_conn(
                &[(setting::INITIAL_WINDOW_SIZE, 4 * 1024 * 1024)],
                Duration::from_secs(5),
                Duration::from_secs(5),
                Some(0),
            );
            {
                let mut wu = Vec::new();
                frame::window_update(&mut wu, 0, 4 * 1024 * 1024);
                let mut inner = h2.lock();
                assert_eq!(inner.conn.recv(&wu).unwrap(), wu.len());
            }
            let task = tokio::spawn(driver.run());
            let Open::Stream(stream) = h2.open(&get_fields(), false) else {
                panic!("expected stream");
            };
            let uploader = tokio::spawn(async move {
                let mut upload = stream.upload();
                let chunk = vec![b'U'; 32 * 1024];
                for _ in 0..32 {
                    upload.data(&chunk).await.unwrap();
                }
                upload.end(b"").await.unwrap();
                // Keep `stream` alive until the driver flushes DATA + END_STREAM.
                stream
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !uploader.is_finished(),
                "stalled write socket must backpressure active upload"
            );
            let buffered = h2.lock().pending_out;
            assert!(
                buffered <= OUTPUT_HIGH_WATER + 64 * 1024,
                "stalled upload buffered {buffered} bytes, exceeding OUTPUT_HIGH_WATER cap"
            );

            // Releasing the write socket lets the entire 1 MiB upload + END_STREAM
            // reach the mock peer intact.
            peer.set_write_budget(None);
            let stream = tokio::time::timeout(Duration::from_secs(2), uploader)
                .await
                .expect("upload completes once socket unblocks")
                .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let (body_len, saw_end_stream) = loop {
                let frames = parse_frames(&peer.written());
                let mut received = 0usize;
                let mut all_u = true;
                let mut end_stream = false;
                for (kind, flags, id, payload) in &frames {
                    if *kind == frame::DATA && *id == 1 {
                        received += payload.len();
                        all_u &= payload.iter().all(|&b| b == b'U');
                        if (*flags & frame::END_STREAM) != 0 {
                            end_stream = true;
                        }
                    }
                }
                if end_stream && received == 1024 * 1024 {
                    assert!(all_u, "upload DATA payload corrupted");
                    break (received, end_stream);
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for 1 MiB DATA + END_STREAM (got {received} bytes, end_stream={end_stream})"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!(body_len, 1024 * 1024);
            assert!(saw_end_stream);

            drop(stream);
            h2.shutdown();
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("driver exits cleanly after shutdown")
                .unwrap();
        });
    }
}
