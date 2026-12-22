//! Static file HTTP response emission: pre-header body verification,
//! cache-hit and cache-miss writers, per-chunk HTTP/1.x writes for large
//! cached bodies (`> 64 KiB` in `32 KiB` slices), and adaptively sized
//! streaming disk/compressed readers (`16 KiB` up to `64 KiB`).

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use caph_config::Coding;
use caph_files::Outcome as FileOutcome;
use caph_http::io::timeout;

use super::{
    BUFFER_COMPRESS_LIMIT, FileRequest, H1_SINGLE_WRITE_LIMIT, INITIAL_STREAM_CHUNK,
    MAX_STREAM_CHUNK, OwnedBody, STREAM_GROW_THRESHOLD,
    cache::{CacheHit, CachedPayload},
    h1_static_chunk_size,
    resolve::{LoadedFile, SelectedRep, read_range_into},
};
use crate::{
    downstream::{BodyLength, Downstream, FieldSink, Protocol, ResponseStart},
    encode,
    forward::Outcome,
    headers::{Rules, response_fields},
    local::{self, Local},
};

fn verify_body_source(body: &OwnedBody, total_len: u64, start: u64, end: u64) -> io::Result<()> {
    let expected = end.saturating_sub(start);
    if expected == 0 {
        return Ok(());
    }
    match body {
        OwnedBody::Memory(bytes)
            if bytes.len() as u64 == total_len && start <= end && end <= total_len =>
        {
            Ok(())
        }
        OwnedBody::File(_) if start <= end && end <= total_len => Ok(()),
        OwnedBody::Memory(_) | OwnedBody::File(_) | OwnedBody::Empty => Err(io::Error::other(
            "file body unavailable for announced length",
        )),
    }
}

/// Sends an owned in-memory body slice `bytes[start..end]` to `d`.
///
/// - On HTTP/2 and HTTP/3, full slices go through zero-copy
///   [`Downstream::data_shared`].
/// - On HTTP/1.x, slices up to [`H1_SINGLE_WRITE_LIMIT`] (64 KiB) go out in one
///   write (coalesced or vectored with the response head), while larger slices
///   (`> 64 KiB`, up to `MAX_CACHED_FILE`) are sent in `32 KiB`
///   ([`H1_LARGE_CHUNK`](super::H1_LARGE_CHUNK)) pieces so `TCP_NOTSENT_LOWAT`
///   and `RateWatch` take effect promptly on slow readers.
async fn send_memory_body<D: Downstream>(
    d: &mut D,
    bytes: Arc<[u8]>,
    start: u64,
    end: u64,
    idle: Duration,
) -> io::Result<u64> {
    if end <= start {
        return Ok(0);
    }
    let start_idx = start as usize;
    let end_idx = end as usize;
    let total = end - start;
    let is_h1 = matches!(d.protocol(), Protocol::Http10 | Protocol::Http11);
    if start_idx == 0 && end_idx == bytes.len() && (!is_h1 || bytes.len() <= H1_SINGLE_WRITE_LIMIT)
    {
        timeout(idle, d.data_shared(bytes)).await??;
        return Ok(total);
    }
    let slice = &bytes[start_idx..end_idx];
    let chunk_size = if is_h1 {
        h1_static_chunk_size(slice.len())
    } else {
        slice.len()
    };
    for part in slice.chunks(chunk_size) {
        timeout(idle, d.data(part)).await??;
    }
    Ok(total)
}

pub(super) async fn send_loaded<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    loaded: LoadedFile,
) -> io::Result<Outcome> {
    match loaded.outcome {
        FileOutcome::PreconditionFailed => {
            let local = Local {
                status: 412,
                headers: &[(b"Vary", b"Accept-Encoding")],
                ..Local::default()
            };
            return send_local(d, &local, request).await;
        }
        FileOutcome::RangeNotSatisfiable => {
            let unsatisfied = format!("bytes */{}", loaded.base_id.len);
            let local = Local {
                status: 416,
                headers: &[
                    (b"Content-Range", unsatisfied.as_bytes()),
                    (b"Vary", b"Accept-Encoding"),
                ],
                ..Local::default()
            };
            return send_local(d, &local, request).await;
        }
        FileOutcome::Full | FileOutcome::Partial { .. } | FileOutcome::NotModified => {}
    }

    match loaded.rep {
        SelectedRep::Sidecar {
            coding,
            id,
            etag,
            last_modified,
            body,
            ..
        } => {
            let status = match loaded.outcome {
                FileOutcome::NotModified => 304,
                FileOutcome::Full => 200,
                _ => {
                    return Err(io::Error::other(
                        "unexpected range outcome for precompressed sidecar",
                    ));
                }
            };
            if !head_only && status == 200 {
                verify_body_source(&body, id.len, 0, id.len)?;
            }
            let length = if status == 304 {
                BodyLength::None
            } else {
                BodyLength::Known(id.len)
            };
            let content_coding = (status == 200).then_some(coding);
            send_file_head(
                d,
                request,
                status,
                length,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                content_coding,
                None,
            )
            .await?;
            let bytes_out = if head_only || status == 304 || id.len == 0 {
                0
            } else {
                match body {
                    OwnedBody::Memory(bytes) => {
                        send_memory_body(d, bytes, 0, id.len, request.idle).await?
                    }
                    OwnedBody::File(file) => stream(d, file, 0, id.len, request.idle).await?,
                    OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        SelectedRep::Dynamic {
            coding,
            etag,
            last_modified,
            ..
        } => {
            let status = match loaded.outcome {
                FileOutcome::NotModified => 304,
                FileOutcome::Full => 200,
                _ => {
                    return Err(io::Error::other(
                        "unexpected range outcome for compressed response",
                    ));
                }
            };
            if status == 304 {
                send_file_head(
                    d,
                    request,
                    304,
                    BodyLength::None,
                    etag.as_bytes(),
                    last_modified.as_bytes(),
                    loaded.content_type,
                    None,
                    None,
                )
                .await?;
                timeout(request.idle, d.end(b"")).await??;
                return Ok(Outcome {
                    status: 304,
                    bytes_out: 0,
                    keep_alive: request.keep_alive,
                    upstream: None,
                });
            }
            if head_only {
                // RFC 9110 §9.3.2 / RFC 9112 §6.3: dynamically compressed HEAD
                // emits the same ETag and Content-Encoding as GET and omits
                // Content-Length (and Transfer-Encoding) with zero body bytes.
                send_file_head(
                    d,
                    request,
                    200,
                    BodyLength::None,
                    etag.as_bytes(),
                    last_modified.as_bytes(),
                    loaded.content_type,
                    Some(coding),
                    None,
                )
                .await?;
                timeout(request.idle, d.end(b"")).await??;
                return Ok(Outcome {
                    status: 200,
                    bytes_out: 0,
                    keep_alive: request.keep_alive,
                    upstream: None,
                });
            }
            if loaded.base_id.len <= BUFFER_COMPRESS_LIMIT {
                verify_body_source(&loaded.base_body, loaded.base_id.len, 0, loaded.base_id.len)?;
                let compressed = match loaded.base_body {
                    OwnedBody::Memory(raw) => {
                        tokio::task::spawn_blocking(move || encode::compress(coding, &raw))
                            .await
                            .map_err(io::Error::other)?
                    }
                    OwnedBody::Empty if loaded.base_id.len == 0 => encode::compress(coding, &[]),
                    OwnedBody::File(_) | OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                };
                send_file_head(
                    d,
                    request,
                    200,
                    BodyLength::Known(compressed.len() as u64),
                    etag.as_bytes(),
                    last_modified.as_bytes(),
                    loaded.content_type,
                    Some(coding),
                    None,
                )
                .await?;
                let bytes_out = send_buffered_slice(d, &compressed, request.idle).await?;
                timeout(request.idle, d.end(b"")).await??;
                return Ok(Outcome {
                    status: 200,
                    bytes_out,
                    keep_alive: request.keep_alive,
                    upstream: None,
                });
            }
            let stream_file = match loaded.base_body {
                OwnedBody::File(file) => file,
                _ => {
                    return Err(io::Error::other(
                        "file body unavailable for announced length",
                    ));
                }
            };
            send_file_head(
                d,
                request,
                200,
                BodyLength::Unknown,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                Some(coding),
                None,
            )
            .await?;
            let bytes_out =
                stream_compressed(d, stream_file, loaded.base_id.len, coding, request.idle).await?;
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 200,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        SelectedRep::Identity {
            etag,
            last_modified,
            ..
        } => {
            let mut content_range = None;
            let (status, range) = match loaded.outcome {
                FileOutcome::Full => (200, Some((0, loaded.base_id.len))),
                FileOutcome::Partial { start, end } => {
                    content_range = Some(format!("bytes {start}-{end}/{}", loaded.base_id.len));
                    (206, Some((start, end + 1)))
                }
                FileOutcome::NotModified => (304, None),
                _ => {
                    return Err(io::Error::other("unexpected file outcome"));
                }
            };
            if !head_only && let Some((start, end)) = range {
                verify_body_source(&loaded.base_body, loaded.base_id.len, start, end)?;
            }
            let length = if status == 304 {
                BodyLength::None
            } else {
                BodyLength::Known(range.map_or(0, |(start, end)| end - start))
            };
            send_file_head(
                d,
                request,
                status,
                length,
                etag.as_bytes(),
                last_modified.as_bytes(),
                loaded.content_type,
                None,
                content_range.as_deref(),
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else if let Some((start, end)) = range
                && end > start
            {
                match loaded.base_body {
                    OwnedBody::Memory(bytes) => {
                        send_memory_body(d, bytes, start, end, request.idle).await?
                    }
                    OwnedBody::File(file) => stream(d, file, start, end, request.idle).await?,
                    OwnedBody::Empty => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            } else {
                0
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
    }
}

async fn send_buffered_slice<D: Downstream>(
    d: &mut D,
    bytes: &[u8],
    idle: Duration,
) -> io::Result<u64> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let is_h1 = matches!(d.protocol(), Protocol::Http10 | Protocol::Http11);
    let chunk_size = if is_h1 {
        h1_static_chunk_size(bytes.len())
    } else {
        bytes.len()
    };
    for part in bytes.chunks(chunk_size) {
        timeout(idle, d.data(part)).await??;
    }
    Ok(bytes.len() as u64)
}

pub(super) async fn send_cache_hit<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    hit: CacheHit,
) -> io::Result<Outcome> {
    match hit {
        CacheHit::PreconditionFailed => {
            let local = Local {
                status: 412,
                headers: &[(b"Vary", b"Accept-Encoding")],
                ..Local::default()
            };
            send_local(d, &local, request).await
        }
        CacheHit::RangeNotSatisfiable { total_len } => {
            let unsatisfied = format!("bytes */{total_len}");
            let local = Local {
                status: 416,
                headers: &[
                    (b"Content-Range", unsatisfied.as_bytes()),
                    (b"Vary", b"Accept-Encoding"),
                ],
                ..Local::default()
            };
            send_local(d, &local, request).await
        }
        CacheHit::NotModified {
            etag,
            last_modified,
        } => {
            send_file_head(
                d,
                request,
                304,
                BodyLength::None,
                etag.as_bytes(),
                last_modified.as_bytes(),
                "",
                None,
                None,
            )
            .await?;
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 304,
                bytes_out: 0,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        CacheHit::DynamicFull { payload, coding } => {
            Box::pin(send_dynamic_hit(d, request, head_only, payload, coding)).await
        }
        CacheHit::Partial {
            payload,
            start,
            end_exclusive,
            total_len,
        } => {
            let bytes = payload
                .bytes
                .ok_or_else(|| io::Error::other("file body unavailable for announced length"))?;
            if bytes.len() as u64 != total_len
                || start >= end_exclusive
                || end_exclusive > total_len
            {
                return Err(io::Error::other(
                    "file body unavailable for announced length",
                ));
            }
            let content_range = format!("bytes {start}-{}/{total_len}", end_exclusive - 1);
            send_file_head(
                d,
                request,
                206,
                BodyLength::Known(end_exclusive - start),
                payload.etag.as_bytes(),
                payload.last_modified.as_bytes(),
                payload.content_type,
                None,
                Some(&content_range),
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else {
                send_memory_body(d, bytes, start, end_exclusive, request.idle).await?
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 206,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
        CacheHit::Full {
            payload,
            coding,
            known_len,
        } => {
            if !head_only {
                match known_len {
                    Some(0) => {}
                    Some(len) => {
                        let ok = payload
                            .bytes
                            .as_ref()
                            .is_some_and(|b| b.len() as u64 == len);
                        if !ok {
                            return Err(io::Error::other(
                                "file body unavailable for announced length",
                            ));
                        }
                    }
                    None => {
                        return Err(io::Error::other(
                            "file body unavailable for announced length",
                        ));
                    }
                }
            }
            let length = match known_len {
                Some(len) => BodyLength::Known(len),
                None => BodyLength::None,
            };
            send_file_head(
                d,
                request,
                200,
                length,
                payload.etag.as_bytes(),
                payload.last_modified.as_bytes(),
                payload.content_type,
                coding,
                None,
            )
            .await?;
            let bytes_out = if head_only {
                0
            } else if let Some(len) = known_len
                && len > 0
            {
                let bytes = payload.bytes.ok_or_else(|| {
                    io::Error::other("file body unavailable for announced length")
                })?;
                send_memory_body(d, bytes, 0, len, request.idle).await?
            } else {
                0
            };
            timeout(request.idle, d.end(b"")).await??;
            Ok(Outcome {
                status: 200,
                bytes_out,
                keep_alive: request.keep_alive,
                upstream: None,
            })
        }
    }
}

async fn send_dynamic_hit<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    head_only: bool,
    payload: CachedPayload,
    coding: Coding,
) -> io::Result<Outcome> {
    let raw = payload
        .bytes
        .ok_or_else(|| io::Error::other("file body unavailable for announced length"))?;
    let compressed = tokio::task::spawn_blocking(move || encode::compress(coding, &raw))
        .await
        .map_err(io::Error::other)?;
    send_file_head(
        d,
        request,
        200,
        BodyLength::Known(compressed.len() as u64),
        payload.etag.as_bytes(),
        payload.last_modified.as_bytes(),
        payload.content_type,
        Some(coding),
        None,
    )
    .await?;
    let bytes_out = if head_only {
        0
    } else {
        send_buffered_slice(d, &compressed, request.idle).await?
    };
    timeout(request.idle, d.end(b"")).await??;
    Ok(Outcome {
        status: 200,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_file_head<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    status: u16,
    length: BodyLength,
    etag: &[u8],
    last_modified: &[u8],
    content_type: &str,
    coding: Option<Coding>,
    content_range: Option<&str>,
) -> io::Result<()> {
    let date = caph_codec::time::http_date_now();
    let mut fields: [(&[u8], &[u8]); 8] = [(&b""[..], &b""[..]); 8];
    let mut count = 0usize;
    fields[count] = (b"Date", &date[..]);
    count += 1;
    fields[count] = (b"ETag", etag);
    count += 1;
    fields[count] = (b"Last-Modified", last_modified);
    count += 1;
    if status != 304 {
        fields[count] = (b"Content-Type", content_type.as_bytes());
        count += 1;
    }
    if let Some(coding) = coding {
        fields[count] = (b"Content-Encoding", coding.token().as_bytes());
        count += 1;
    } else if status != 304 {
        fields[count] = (b"Accept-Ranges", b"bytes");
        count += 1;
    }
    // Caddy's file_server always varies files on Accept-Encoding.
    fields[count] = (b"Vary", b"Accept-Encoding");
    count += 1;
    if let Some(content_range) = content_range {
        fields[count] = (b"Content-Range", content_range.as_bytes());
        count += 1;
    }
    let rules = Rules::new(&[], request.rules);
    let write_fields = |sink: &mut dyn FieldSink| {
        response_fields(
            sink,
            false,
            fields[..count].iter().copied(),
            |_| false,
            &rules,
            request.vars,
        );
    };
    timeout(
        request.idle,
        d.start(
            &ResponseStart {
                status,
                reason: b"",
                length,
                bodiless_length: None,
                keep_alive: request.keep_alive,
                upgrade: None,
                flush: false,
            },
            &write_fields,
        ),
    )
    .await??;
    Ok(())
}

/// Compresses and sends a large file in pieces; reading and compressing both
/// happen on a blocking thread, starting with an [`INITIAL_STREAM_CHUNK`]
/// (16 KiB) read buffer so stalled slow readers hold minimal userspace memory
/// and growing adaptively up to [`MAX_STREAM_CHUNK`] (64 KiB) when writes
/// complete within [`STREAM_GROW_THRESHOLD`] (50 ms).
pub(super) async fn stream_compressed<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    len: u64,
    coding: Coding,
    idle: Duration,
) -> io::Result<u64> {
    let mut compressor = encode::Stream::new(coding, Some(len));
    let mut chunk_size = INITIAL_STREAM_CHUNK;
    let mut read_buf = vec![0u8; len.min(chunk_size as u64) as usize];
    let mut offset = 0u64;
    let mut total = 0u64;
    loop {
        let reader = Arc::clone(&file);
        let want = (len - offset).min(chunk_size as u64) as usize;
        let done = offset + want as u64 == len;
        let (back, buf) = tokio::task::spawn_blocking(move || {
            read_range_into(&reader, offset, want, &mut read_buf)?;
            compressor.write_chunk(&read_buf, done);
            Ok::<_, io::Error>((compressor, read_buf))
        })
        .await
        .map_err(io::Error::other)??;
        compressor = back;
        read_buf = buf;
        offset += want as u64;
        let out = compressor.output();
        if !out.is_empty() {
            total += out.len() as u64;
            let write_started = (chunk_size < MAX_STREAM_CHUNK).then(Instant::now);
            tokio::time::timeout(idle, d.data(out))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
            if let Some(started) = write_started
                && started.elapsed() < STREAM_GROW_THRESHOLD
            {
                chunk_size = (chunk_size * 2).min(MAX_STREAM_CHUNK);
            }
        }
        if done {
            return Ok(total);
        }
    }
}

/// Sends `file[start..end]`, starting with an [`INITIAL_STREAM_CHUNK`] (16 KiB)
/// buffer so stalled slow readers hold minimal userspace memory and growing
/// adaptively up to [`MAX_STREAM_CHUNK`] (64 KiB) when writes complete within
/// [`STREAM_GROW_THRESHOLD`] (50 ms).
pub(super) async fn stream<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    start: u64,
    end: u64,
    idle: Duration,
) -> io::Result<u64> {
    let mut offset = start;
    let mut chunk_size = INITIAL_STREAM_CHUNK;
    let mut buf = vec![0u8; (end - start).min(chunk_size as u64) as usize];
    while offset < end {
        let want = (end - offset).min(chunk_size as u64) as usize;
        let reader = Arc::clone(&file);
        // A file truncated underneath us cannot meet the promised length, so
        // the error ends the connection rather than desynchronizing it.
        buf = tokio::task::spawn_blocking(move || {
            read_range_into(&reader, offset, want, &mut buf)?;
            Ok::<_, io::Error>(buf)
        })
        .await
        .map_err(io::Error::other)??;
        offset += buf.len() as u64;
        let write_started = (chunk_size < MAX_STREAM_CHUNK).then(Instant::now);
        tokio::time::timeout(idle, d.data(&buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
        if let Some(started) = write_started
            && started.elapsed() < STREAM_GROW_THRESHOLD
        {
            chunk_size = (chunk_size * 2).min(MAX_STREAM_CHUNK);
        }
    }
    Ok(end - start)
}

pub(super) async fn redirect<D: Downstream>(
    d: &mut D,
    request: &FileRequest<'_>,
    path: &str,
) -> io::Result<Outcome> {
    let location = match request.query {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    let local = Local {
        status: 308,
        location: Some(&location),
        ..Local::default()
    };
    send_local(d, &local, request).await
}

pub(super) async fn send_local<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    request: &FileRequest<'_>,
) -> io::Result<Outcome> {
    let bytes_out = local::send_with_timeout(
        d,
        local,
        request.rules,
        request.vars,
        request.keep_alive,
        request.idle,
    )
    .await?;
    Ok(Outcome {
        status: local.status,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
}
