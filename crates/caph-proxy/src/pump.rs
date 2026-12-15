//! Streaming one message body between the client and an upstream, in
//! either direction: through the framing of each side ([`pump`], with
//! optional compression), or zero-copy with splice(2) for a large plain
//! body ([`splice_body`]). Every wait on either side is bounded by `idle`,
//! and an error says which side failed, so a client that stopped reading is
//! never blamed on the upstream.

use std::time::Duration;

use caph_http::buf::RecvBuf;
use tokio::net::TcpStream;

use crate::{
    downstream::{BodySink, BodySource, Downstream, Next},
    encode, splice,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// Reading from the sender failed or its framing was invalid.
    Source,
    /// Writing to the receiver failed.
    Sink,
}

#[derive(Debug)]
pub(crate) struct PumpError {
    pub side: Side,
    pub timed_out: bool,
    pub detail: String,
}

impl PumpError {
    pub fn source(detail: impl ToString, timed_out: bool) -> PumpError {
        PumpError {
            side: Side::Source,
            timed_out,
            detail: detail.to_string(),
        }
    }

    pub fn sink(detail: impl ToString) -> PumpError {
        PumpError {
            side: Side::Sink,
            timed_out: false,
            detail: detail.to_string(),
        }
    }
}

/// Relays a `len`-byte body: what came with the upstream's head through the
/// usual write (joined to the response head), the rest spliced from the
/// upstream socket straight into the client's (`crate::splice`).
pub(crate) async fn splice_body<D: Downstream>(
    d: &mut D,
    upstream: &TcpStream,
    up_buf: &mut RecvBuf,
    len: u64,
    idle: Duration,
) -> Result<u64, PumpError> {
    let buffered = up_buf.len();
    if buffered > 0 {
        write(d, up_buf.as_slice(), idle).await?;
        up_buf.consume(buffered);
    }
    let client = match tokio::time::timeout(idle, d.splice_target()).await {
        Ok(Ok(Some(client))) => client,
        Ok(Ok(None)) => return Err(PumpError::sink("client cannot take a spliced body")),
        Ok(Err(e)) => return Err(PumpError::sink(e)),
        Err(_) => return Err(PumpError::sink("write timed out")),
    };
    match splice::relay(upstream, client, len - buffered as u64, idle).await {
        Ok(()) => {}
        Err(splice::Failure::Upstream(detail)) => return Err(PumpError::source(detail, false)),
        Err(splice::Failure::Client(detail)) => return Err(PumpError::sink(detail)),
    }
    match tokio::time::timeout(idle, d.end(b"")).await {
        Ok(Ok(())) => Ok(len),
        Ok(Err(e)) => Err(PumpError::sink(e)),
        Err(_) => Err(PumpError::sink("write timed out")),
    }
}

/// How long compressed output waits for more input before it is flushed: long
/// enough to coalesce the reads of one burst into one block (every zstd block
/// or Brotli meta-block repeats its tables), short enough that an SSE event
/// still arrives at once.
const COALESCE: Duration = Duration::from_millis(2);

/// Streams one body from `src` to `dst`, each adding or removing its own
/// framing, and compresses it with `compressor` when given. Returns the
/// bytes written. Each wait on either side may last at most `idle`.
pub(crate) async fn pump<Src, Dst>(
    src: &mut Src,
    dst: &mut Dst,
    idle: Duration,
    mut compressor: Option<&mut encode::Stream>,
) -> Result<u64, PumpError>
where
    Src: BodySource + ?Sized,
    Dst: BodySink + ?Sized,
{
    let mut total = 0u64;
    // Compressed input not yet flushed out of the encoder.
    let mut unflushed = false;
    loop {
        match src
            .try_next()
            .map_err(|e| PumpError::source(e.detail, e.timed_out))?
        {
            Next::Data(data) => {
                let out = match compressor.as_deref_mut() {
                    Some(compressor) => {
                        unflushed = true;
                        compressor.write(data)
                    }
                    None => data,
                };
                if out.is_empty() {
                    continue; // the compressor is still buffering
                }
                total += out.len() as u64;
                write(dst, out, idle).await?;
            }
            Next::Wait => {
                // About to wait on the source: flush, so a stream such as SSE
                // reaches the client now rather than with the next event, but
                // first give the rest of a burst a moment to arrive. Dropping
                // `fill` on the timer is safe (`BodySource::fill`).
                if let Some(compressor) = compressor.as_deref_mut()
                    && unflushed
                {
                    if let Ok(filled) = tokio::time::timeout(COALESCE, src.fill(idle)).await {
                        filled.map_err(|e| PumpError::source(e.detail, e.timed_out))?;
                        continue;
                    }
                    unflushed = false;
                    let out = compressor.flush();
                    total += out.len() as u64;
                    write(dst, out, idle).await?;
                }
                src.fill(idle)
                    .await
                    .map_err(|e| PumpError::source(e.detail, e.timed_out))?;
            }
            Next::End => break,
        }
    }
    if let Some(compressor) = compressor {
        let tail = compressor.finish();
        total += tail.len() as u64;
        write(dst, tail, idle).await?;
    }
    match tokio::time::timeout(idle, dst.end(src.trailers())).await {
        Ok(Ok(())) => Ok(total),
        Ok(Err(e)) => Err(PumpError::sink(e)),
        Err(_) => Err(PumpError::sink("write timed out")),
    }
}

pub(crate) async fn write<Dst: BodySink + ?Sized>(
    dst: &mut Dst,
    bytes: &[u8],
    idle: Duration,
) -> Result<(), PumpError> {
    match tokio::time::timeout(idle, dst.data(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(PumpError::sink(e)),
        Err(_) => Err(PumpError::sink("write timed out")),
    }
}
