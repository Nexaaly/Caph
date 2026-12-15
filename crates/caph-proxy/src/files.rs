//! The `files` handler: finds the file with `caph-files` on a blocking thread,
//! answers conditional and range requests, and streams the bytes.
//!
//! Responses go through the same header rules as every other response, so a
//! site's `header` lines apply to files too. The file is opened once and its
//! metadata read from that handle, so the length and ETag always describe the
//! bytes sent even if a deploy replaces the file mid-request. A client that
//! stops reading for longer than `idle` is dropped.

use std::{
    io,
    os::unix::fs::FileExt,
    sync::Arc,
    time::{Duration, SystemTime},
};

use caph_config::{Coding, Encode, FilesSpec, HeaderOp, RequestVars};
use caph_files::{Conditions, Outcome as FileOutcome, Resolution, Validators, mime};
use caph_http::io::{Either, race, timeout};

use crate::{
    downstream::{BodyLength, Downstream, FieldSink, ResponseStart},
    encode,
    forward::Outcome,
    headers::{Rules, response_fields},
    local::{self, Local},
};

/// Read size for streaming; small files go out with the head in one write.
const CHUNK: usize = 256 * 1024;
/// Files up to this size are compressed in one piece, keeping Content-Length.
const BUFFER_COMPRESS_LIMIT: u64 = 1024 * 1024;

pub struct FileRequest<'a> {
    pub spec: &'a FilesSpec,
    /// Decoded canonical path.
    pub path: &'a [u8],
    /// The same path percent-encoded, for redirects.
    pub encoded: &'a str,
    pub query: Option<&'a str>,
    pub rules: &'a [HeaderOp],
    pub vars: &'a RequestVars<'a>,
    pub keep_alive: bool,
    /// Longest stall while the client reads the body.
    pub idle: Duration,
    /// The site's `encode` settings.
    pub encode: Option<&'a Encode>,
}

pub async fn serve<D: Downstream>(d: &mut D, request: &FileRequest<'_>) -> io::Result<Outcome> {
    // Poll cancellation on the left so already-reset HTTP/2 or HTTP/3 streams
    // skip `spawn_blocking` file resolution and compression.
    let cancellation = d.cancellation();
    match race(cancellation.wait(), serve_inner(d, request)).await {
        Either::Left(()) => Ok(Outcome {
            status: 499,
            bytes_out: 0,
            keep_alive: false,
            upstream: None,
        }),
        Either::Right(outcome) => outcome,
    }
}

async fn serve_inner<D: Downstream>(d: &mut D, request: &FileRequest<'_>) -> io::Result<Outcome> {
    let head_only = d.head().method() == b"HEAD";
    if d.head().method() != b"GET" && !head_only {
        let local = Local {
            status: 405,
            headers: &[(b"Allow", b"GET, HEAD")],
            ..Local::default()
        };
        return send_local(d, &local, request).await;
    }

    let spec = request.spec.clone();
    let path = request.path.to_vec();
    let resolution = tokio::task::spawn_blocking(move || {
        caph_files::resolve::resolve(
            &caph_files::Options {
                root: &spec.root,
                try_files: &spec.try_files,
                index: &spec.index,
            },
            &path,
        )
    })
    .await
    .map_err(io::Error::other)?;
    let open = match resolution {
        Ok(Resolution::File(open)) => open,
        Ok(Resolution::NotFound) => {
            return send_local(d, &Local::error(404, None), request).await;
        }
        Ok(Resolution::AddSlash) => {
            return redirect(d, request, &format!("{}/", request.encoded)).await;
        }
        Ok(Resolution::RemoveSlash) => {
            let trimmed = request.encoded.strip_suffix('/').unwrap_or(request.encoded);
            return redirect(d, request, trimmed).await;
        }
        Err(e) => {
            caph_obs::error!("files {}: {e}", request.spec.root.display());
            return send_local(d, &Local::error(500, None), request).await;
        }
    };

    let validators = Validators::new(open.len, open.modified);
    let head = d.head();
    let header = |name: &[u8]| head.header(name).and_then(|v| std::str::from_utf8(v).ok());
    let conditions = Conditions {
        method: head.method(),
        if_match: header(b"if-match"),
        if_none_match: header(b"if-none-match"),
        if_modified_since: header(b"if-modified-since"),
        if_unmodified_since: header(b"if-unmodified-since"),
        range: header(b"range"),
        if_range: header(b"if-range"),
    };
    let outcome = caph_files::conditional::evaluate(&conditions, &validators, open.len);

    let etag = validators.etag();
    let last_modified = validators.last_modified();
    let mut content_range = None;
    let (status, range) = match outcome {
        FileOutcome::Full => (200, Some((0, open.len))),
        FileOutcome::Partial { start, end } => {
            content_range = Some(format!("bytes {start}-{end}/{}", open.len));
            (206, Some((start, end + 1)))
        }
        FileOutcome::NotModified => (304, None),
        FileOutcome::PreconditionFailed => {
            let local = Local {
                status: 412,
                headers: &[(b"Vary", b"Accept-Encoding")],
                ..Local::default()
            };
            return send_local(d, &local, request).await;
        }
        FileOutcome::RangeNotSatisfiable => {
            let unsatisfied = format!("bytes */{}", open.len);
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
    };

    // Would the full representation be compressed for this client? That also
    // picks the ETag a 304 must repeat.
    let content_type = mime::content_type(&open.path);
    let full = encode::decide(
        request.encode,
        encode::RequestInfo {
            method: d.head().method(),
            streams: d.can_stream(),
            accept_encoding: d.head().header(b"accept-encoding"),
        },
        encode::ResponseInfo {
            status: 200,
            content_type: Some(content_type.as_bytes()),
            content_encoding: None,
            cache_control: None,
            length: Some(open.len),
        },
    );
    let coding = full.coding().filter(|_| status == 200);
    let etag = match full.coding() {
        Some(c) if matches!(status, 200 | 304) => encode::encoded_etag(etag.as_bytes(), c),
        _ => etag.into_bytes(),
    };

    let date = caph_codec::time::http_date(SystemTime::now());
    let mut fields: Vec<(&[u8], &[u8])> = vec![
        (b"Date", date.as_bytes()),
        (b"ETag", &etag),
        (b"Last-Modified", last_modified.as_bytes()),
    ];
    if status != 304 {
        fields.push((b"Content-Type", content_type.as_bytes()));
    }
    if let Some(coding) = coding {
        fields.push((b"Content-Encoding", coding.token().as_bytes()));
    } else if status != 304 {
        fields.push((b"Accept-Ranges", b"bytes"));
    }
    // Caddy's file_server always varies files on Accept-Encoding.
    fields.push((b"Vary", b"Accept-Encoding"));
    if let Some(content_range) = &content_range {
        fields.push((b"Content-Range", content_range.as_bytes()));
    }
    let file = Arc::new(open.file);

    // A compressed body up to this size is compressed whole, so it keeps an
    // exact Content-Length; larger ones stream.
    let mut compressed = None;
    if let Some(coding) = coding
        && !head_only
        && open.len <= BUFFER_COMPRESS_LIMIT
    {
        let reader = Arc::clone(&file);
        let len = open.len as usize;
        let body = tokio::task::spawn_blocking(move || {
            let data = read_range(&reader, 0, len)?;
            Ok::<_, io::Error>(encode::compress(coding, &data))
        })
        .await
        .map_err(io::Error::other)??;
        compressed = Some(body);
    }
    let length = match (status, coding, &compressed) {
        (304, _, _) => BodyLength::None,
        (_, Some(_), Some(body)) => BodyLength::Known(body.len() as u64),
        (_, Some(_), None) => BodyLength::Unknown,
        _ => BodyLength::Known(range.map_or(0, |(start, end)| end - start)),
    };
    let rules = Rules::new(&[], request.rules);
    let write_fields = |sink: &mut dyn FieldSink| {
        response_fields(
            sink,
            false,
            fields.iter().copied(),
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

    let bytes_out = match (range, compressed) {
        _ if head_only => 0,
        (_, Some(body)) => {
            timeout(request.idle, d.data(&body)).await??;
            body.len() as u64
        }
        (Some((start, end)), None) if end > start => match coding {
            Some(coding) => stream_compressed(d, file, open.len, coding, request.idle).await?,
            None => stream(d, file, start, end, request.idle).await?,
        },
        _ => 0,
    };
    timeout(request.idle, d.end(b"")).await??;
    Ok(Outcome {
        status,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
}

/// Reads exactly `len` bytes at `offset`, or fails if the file shrank.
fn read_range(file: &std::fs::File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut data[filled..], offset + filled as u64)? {
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while serving",
                ));
            }
            n => filled += n,
        }
    }
    Ok(data)
}

/// Compresses and sends a large file in pieces; reading and compressing both
/// happen on a blocking thread.
async fn stream_compressed<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    len: u64,
    coding: Coding,
    idle: Duration,
) -> io::Result<u64> {
    let mut compressor = encode::Stream::new(coding, Some(len));
    let mut offset = 0u64;
    let mut total = 0u64;
    loop {
        let reader = Arc::clone(&file);
        let want = (len - offset).min(CHUNK as u64) as usize;
        let done = offset + want as u64 == len;
        let (back, chunk) = tokio::task::spawn_blocking(move || {
            let data = read_range(&reader, offset, want)?;
            let mut out = compressor.write(&data).to_vec();
            if done {
                out.extend_from_slice(compressor.finish());
            }
            Ok::<_, io::Error>((compressor, out))
        })
        .await
        .map_err(io::Error::other)??;
        compressor = back;
        offset += want as u64;
        total += chunk.len() as u64;
        tokio::time::timeout(idle, d.data(&chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
        if done {
            return Ok(total);
        }
    }
}

/// Sends `file[start..end]`.
async fn stream<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    start: u64,
    end: u64,
    idle: Duration,
) -> io::Result<u64> {
    let mut offset = start;
    while offset < end {
        let want = (end - offset).min(CHUNK as u64) as usize;
        let reader = Arc::clone(&file);
        // A file truncated underneath us cannot meet the promised length, so
        // the error ends the connection rather than desynchronizing it.
        let chunk = tokio::task::spawn_blocking(move || read_range(&reader, offset, want))
            .await
            .map_err(io::Error::other)??;
        offset += chunk.len() as u64;
        tokio::time::timeout(idle, d.data(&chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
    }
    Ok(end - start)
}

async fn redirect<D: Downstream>(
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

async fn send_local<D: Downstream>(
    d: &mut D,
    local: &Local<'_>,
    request: &FileRequest<'_>,
) -> io::Result<Outcome> {
    let bytes_out = local::send(d, local, request.rules, request.vars, request.keep_alive).await?;
    Ok(Outcome {
        status: local.status,
        bytes_out,
        keep_alive: request.keep_alive,
        upstream: None,
    })
}
