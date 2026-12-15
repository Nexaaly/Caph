//! One HTTP/2 or HTTP/3 stream as a byte stream (`AsyncRead` +
//! `AsyncWrite`), for the tunnel of a WebSocket opened with an extended
//! CONNECT (RFC 8441, RFC 9220): the stream's DATA carries the WebSocket
//! bytes, END_STREAM is the orderly close and a reset the abortive one
//! (RFC 8441 section 5). With it, `caph_http::io::copy_bidirectional` relays
//! the tunnel exactly as it relays an HTTP/1.1 one.
//!
//! Reading consumes the request body chunks the driver pushed and returns
//! their flow-control credit as they are read; writing queues DATA with the
//! same backpressure as a response body (`mux::QUEUE_LIMIT`); shutting down
//! sends END_STREAM. Waiting uses owned `Notify` registrations, kept across
//! polls, so no wakeup between a check and a wait is lost.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::futures::OwnedNotified,
};

use crate::mux::{Command, MuxBody, PackedFields, PayloadChunk, QUEUE_LIMIT};

pub(crate) struct MuxIo<'a> {
    body: &'a mut MuxBody,
    /// The chunk being read, and how much of it is consumed.
    chunk: Vec<u8>,
    offset: usize,
    read_wait: Option<Pin<Box<OwnedNotified>>>,
    write_wait: Option<Pin<Box<OwnedNotified>>>,
    ended: bool,
}

impl<'a> MuxIo<'a> {
    pub(crate) fn new(body: &'a mut MuxBody) -> MuxIo<'a> {
        MuxIo {
            body,
            chunk: Vec::new(),
            offset: 0,
            read_wait: None,
            write_wait: None,
            ended: false,
        }
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.ended
    }

    fn reset(&self) -> Option<io::Error> {
        self.body.shared.is_reset().map(|code| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("stream reset: error 0x{code:x}"),
            )
        })
    }
}

impl AsyncRead for MuxIo<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.offset < this.chunk.len() {
                let n = buf.remaining().min(this.chunk.len() - this.offset);
                buf.put_slice(&this.chunk[this.offset..this.offset + n]);
                this.offset += n;
                // The consumed bytes' window returns to the client.
                let _ = this.body.commands.send(Command::Release {
                    stream: this.body.id,
                    bytes: n,
                });
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = this.reset() {
                return Poll::Ready(Err(error));
            }
            {
                let mut inbound = this
                    .body
                    .shared
                    .inbound
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(chunk) = inbound.chunks.pop_front() {
                    drop(inbound);
                    this.chunk = chunk;
                    this.offset = 0;
                    continue;
                }
                if inbound.ended {
                    return Poll::Ready(Ok(())); // END_STREAM: EOF
                }
            }
            // A notify_one sent before this registration left a permit, so
            // the first poll returns at once and the loop looks again.
            let shared = &this.body.shared;
            let wait = this.read_wait.get_or_insert_with(|| {
                Box::pin(Arc::clone(&shared.inbound_ready).notified_owned())
            });
            match wait.as_mut().poll(cx) {
                Poll::Ready(()) => this.read_wait = None,
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxIo<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if let Some(error) = this.reset() {
                return Poll::Ready(Err(error));
            }
            let shared = &this.body.shared;
            if shared.queued.load(Ordering::Acquire) < QUEUE_LIMIT {
                shared.queued.fetch_add(data.len(), Ordering::AcqRel);
                let sent = this.body.commands.send(Command::Data {
                    stream: this.body.id,
                    data: PayloadChunk::from_slice(data),
                });
                return Poll::Ready(match sent {
                    Ok(()) => Ok(data.len()),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection closed",
                    )),
                });
            }
            let wait = this
                .write_wait
                .get_or_insert_with(|| Box::pin(Arc::clone(&shared.drained).notified_owned()));
            match wait.as_mut().poll(cx) {
                Poll::Ready(()) => this.write_wait = None,
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// END_STREAM: the orderly close of the tunnel's sending half.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.ended {
            this.ended = true;
            let _ = this.body.commands.send(Command::End {
                stream: this.body.id,
                trailers: PackedFields::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}
