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
use tokio::{io::AsyncWrite, sync::Notify, time::Sleep};

pub use stream::H2Stream;

use crate::{
    headers::RequestSink,
    upconn::UpstreamStream,
    upstream::{ConnectError, Upstream},
};

/// Output we let pile up before we stop reading, so an upstream that does
/// not read cannot make us buffer without bound.
const OUTPUT_HIGH_WATER: usize = 256 * 1024;

/// Header fields as owned pairs, as the client connection reports them.
pub type FieldVec = Vec<(Vec<u8>, Vec<u8>)>;

pub struct H2Conn {
    inner: Mutex<Inner>,
    label: Arc<str>,
}

struct Inner {
    conn: Connection,
    streams: HashMap<u32, Slot>,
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
            keepalive,
            idle_timer: Box::pin(tokio::time::sleep(keepalive)),
            close_timer: None,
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
        let id = match inner.conn.open(fields, end_stream) {
            Ok(id) => id,
            Err(caph_http::h2::client::OpenError::InvalidFields(why)) => {
                caph_obs::warn!("an HTTP/2 request to {} was not valid: {why}", self.label);
                return Open::Invalid;
            }
            Err(_) => return Open::Full,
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

struct Driver {
    h2: Arc<H2Conn>,
    io: UpstreamStream,
    input: Vec<u8>,
    /// Output taken from the connection, being written.
    out: Vec<u8>,
    keepalive: Duration,
    idle_timer: Pin<Box<Sleep>>,
    /// Bounds how long a closing connection waits for GOAWAY output to drain.
    close_timer: Option<Pin<Box<Sleep>>>,
}

impl Driver {
    async fn run(mut self) {
        std::future::poll_fn(|cx| self.poll(cx)).await;
        self.close();
        let _ = tokio::time::timeout(Duration::from_secs(5), shutdown(&mut self.io)).await;
    }

    /// Marks the connection gone and tells every request still waiting.
    fn close(&self) {
        let mut inner = self.h2.lock();
        inner.closed = true;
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

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            let mut progress = false;
            let finished;
            {
                let mut inner = self.h2.lock();
                inner.dirty = false;
                inner.conn.flush();
                while let Some(event) = inner.conn.poll_event() {
                    dispatch(&mut inner, event);
                    progress = true;
                }
                if self.out.is_empty() {
                    std::mem::swap(&mut self.out, inner.conn.output());
                }
                finished =
                    inner.conn.failure().is_some() || (inner.goaway && inner.streams.is_empty());
                if inner.streams.is_empty() && !inner.goaway {
                    if self.idle_timer.as_mut().poll(cx).is_ready() {
                        // Idle past keepalive: say goodbye, then close.
                        inner.goaway = true;
                        inner.conn.shutdown();
                        progress = true;
                    }
                } else if !inner.streams.is_empty() {
                    self.idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + self.keepalive);
                }
            }

            while !self.out.is_empty() {
                match Pin::new(&mut self.io).poll_write(cx, &self.out) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(n)) => {
                        self.out.drain(..n);
                        progress = true;
                    }
                    Poll::Pending => break,
                }
            }
            let mut flush_pending = false;
            if self.out.is_empty() {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(())) => {
                        if finished {
                            return Poll::Ready(());
                        }
                        self.close_timer = None;
                    }
                    Poll::Pending => flush_pending = true,
                }
            }
            if (!self.out.is_empty() || flush_pending) && finished {
                let wait = self.keepalive.min(Duration::from_secs(5));
                let timer = self
                    .close_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(wait)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }

            let wants_read = self.out.len() < OUTPUT_HIGH_WATER && self.h2.lock().conn.wants_read();
            if wants_read {
                match poll_read_buf(Pin::new(&mut self.io), cx, &mut self.input) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(()),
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
            if let Some(slot) = inner.streams.get_mut(&stream) {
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
