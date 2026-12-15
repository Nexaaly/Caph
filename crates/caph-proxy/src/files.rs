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
            let mut data = Vec::new();
            read_range_into(&reader, 0, len, &mut data)?;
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

/// Reads exactly `len` bytes at `offset` into `buf`, reusing its capacity
/// across chunks, or fails if the file shrank.
fn read_range_into(
    file: &std::fs::File,
    offset: u64,
    len: usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    buf.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        match file.read_at(&mut buf[filled..len], offset + filled as u64) {
            Ok(0) => {
                buf.truncate(filled);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file shrank while serving",
                ));
            }
            Ok(n) => filled += n,
            Err(e) => {
                buf.truncate(filled);
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Compresses and sends a large file in pieces; reading and compressing both
/// happen on a blocking thread, reusing one read buffer and the encoder's own
/// output buffer across chunks.
async fn stream_compressed<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    len: u64,
    coding: Coding,
    idle: Duration,
) -> io::Result<u64> {
    let mut compressor = encode::Stream::new(coding, Some(len));
    let mut read_buf = vec![0u8; len.min(CHUNK as u64) as usize];
    let mut offset = 0u64;
    let mut total = 0u64;
    loop {
        let reader = Arc::clone(&file);
        let want = (len - offset).min(CHUNK as u64) as usize;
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
            tokio::time::timeout(idle, d.data(out))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client stopped reading"))??;
        }
        if done {
            return Ok(total);
        }
    }
}

/// Sends `file[start..end]`, reusing a single buffer capped to
/// `(end - start).min(CHUNK)` across chunks.
async fn stream<D: Downstream>(
    d: &mut D,
    file: Arc<std::fs::File>,
    start: u64,
    end: u64,
    idle: Duration,
) -> io::Result<u64> {
    let mut offset = start;
    let mut buf = vec![0u8; (end - start).min(CHUNK as u64) as usize];
    while offset < end {
        let want = (end - offset).min(CHUNK as u64) as usize;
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
        tokio::time::timeout(idle, d.data(&buf))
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

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        net::SocketAddr,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use caph_http::h1::{Limits, RequestHead};

    use super::*;
    use crate::{
        downstream::{
            BodyFailure, BodySink, BodySource, Cancellation, ConnInfo, Fields, Next, NoBody,
            Protocol,
        },
        mux::Shared as MuxShared,
    };

    static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            loop {
                let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("caph-files-unit-{tag}-{}-{id}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return TempDir { path },
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create temp dir {}: {e}", path.display()),
                }
            }
        }

        fn write(&self, name: &str, data: &[u8]) -> PathBuf {
            let file_path = self.path.join(name);
            std::fs::write(&file_path, data).unwrap();
            file_path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct MockDownstream {
        head: RequestHead,
        info: ConnInfo,
        cancel: Option<Arc<MuxShared>>,
        starts: Vec<(u16, BodyLength)>,
        body: Vec<u8>,
        chunk_ptrs: Vec<usize>,
        chunk_lens: Vec<usize>,
        stall_after: Option<usize>,
        hook: Option<(usize, Box<dyn FnOnce() + Send>)>,
        ended: bool,
    }

    impl MockDownstream {
        fn new(raw_head: &[u8]) -> Self {
            let mut head = RequestHead::new();
            head.parse(raw_head, &Limits::default()).unwrap();
            let info = ConnInfo::new(
                "127.0.0.1:50100".parse::<SocketAddr>().unwrap(),
                8080,
                false,
                None,
            );
            MockDownstream {
                head,
                info,
                cancel: None,
                starts: Vec::new(),
                body: Vec::new(),
                chunk_ptrs: Vec::new(),
                chunk_lens: Vec::new(),
                stall_after: None,
                hook: None,
                ended: false,
            }
        }
    }

    impl BodySource for MockDownstream {
        fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
            Ok(Next::End)
        }

        async fn fill(&mut self, _idle: Duration) -> Result<(), BodyFailure> {
            Ok(())
        }

        fn trailers(&self) -> &[u8] {
            b""
        }
    }

    impl BodySink for MockDownstream {
        async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
            let chunk_index = self.chunk_lens.len();
            if self.stall_after.is_some_and(|n| chunk_index >= n) {
                return std::future::pending().await;
            }
            self.chunk_ptrs.push(bytes.as_ptr() as usize);
            self.chunk_lens.push(bytes.len());
            self.body.extend_from_slice(bytes);
            if self.hook.as_ref().is_some_and(|(at, _)| *at == chunk_index) {
                let (_, action) = self.hook.take().unwrap();
                action();
            }
            Ok(())
        }

        async fn end(&mut self, _trailers: &[u8]) -> io::Result<()> {
            self.ended = true;
            Ok(())
        }
    }

    impl Downstream for MockDownstream {
        type Body = NoBody;

        fn detach_body(&mut self) -> Option<Self::Body> {
            None
        }

        fn head(&self) -> &RequestHead {
            &self.head
        }

        fn info(&self) -> &ConnInfo {
            &self.info
        }

        fn protocol(&self) -> Protocol {
            Protocol::Http11
        }

        fn cancellation(&self) -> Cancellation {
            match &self.cancel {
                Some(shared) => Cancellation::of(Arc::clone(shared)),
                None => Cancellation::never(),
            }
        }

        async fn continue_100(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn discard_body(&mut self) -> bool {
            true
        }

        async fn interim(&mut self, _status: u16, _fields: Fields<'_>) -> io::Result<()> {
            Ok(())
        }

        async fn start(
            &mut self,
            response: &ResponseStart<'_>,
            _fields: Fields<'_>,
        ) -> io::Result<()> {
            self.starts.push((response.status, response.length));
            Ok(())
        }
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(31).wrapping_add(i >> 8) & 0xff) as u8)
            .collect()
    }

    fn compressible_bytes(len: usize) -> Vec<u8> {
        let line = b"<section>caph static file compression streaming check 0123456789</section>\n";
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let take = (len - out.len()).min(line.len());
            out.extend_from_slice(&line[..take]);
        }
        out
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 24) as u8);
        }
        out
    }

    #[test]
    fn identity_stream_reuses_single_buffer_across_large_file_exact_eof_and_ranges() {
        block_on(async {
            let dir = TempDir::new("identity");
            let full_len = 3 * CHUNK + 137;
            let data = pattern_bytes(full_len);
            let path = dir.write("large.bin", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            // 1. Multi-chunk full file (> 256 KiB) with non-multiple tail.
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&file),
                0,
                full_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, full_len as u64);
            assert_eq!(d.body, data);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK, CHUNK, 137]);
            assert!(
                d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]),
                "identity stream must reuse one buffer across chunks: {:?}",
                d.chunk_ptrs
            );

            // 2. Exact multiple of CHUNK (exact EOF with no extra read).
            let exact_len = 2 * CHUNK;
            let exact_path = dir.write("exact.bin", &data[..exact_len]);
            let exact_file = Arc::new(std::fs::File::open(&exact_path).unwrap());
            let mut d = MockDownstream::new(b"GET /exact.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&exact_file),
                0,
                exact_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, exact_len as u64);
            assert_eq!(d.body, &data[..exact_len]);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK]);
            assert_eq!(d.chunk_ptrs[0], d.chunk_ptrs[1]);

            // 3. Multi-chunk unaligned byte range.
            let range_start = 12_345usize;
            let range_end = range_start + 2 * CHUNK + 77;
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(
                &mut d,
                Arc::clone(&file),
                range_start as u64,
                range_end as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(sent, (range_end - range_start) as u64);
            assert_eq!(d.body, &data[range_start..range_end]);
            assert_eq!(d.chunk_lens, vec![CHUNK, CHUNK, 77]);
            assert!(d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]));

            // 4. Small range (< CHUNK) caps initial buffer capacity to remaining.
            let mut small_buf = Vec::new();
            read_range_into(&file, 100, 150, &mut small_buf).unwrap();
            assert_eq!(small_buf, &data[100..250]);
            assert!(small_buf.capacity() < CHUNK);
            let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let sent = stream(&mut d, Arc::clone(&file), 100, 250, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(sent, 150);
            assert_eq!(d.body, &data[100..250]);
            assert_eq!(d.chunk_lens, vec![150]);
        });
    }

    #[test]
    fn compressed_stream_reuses_output_buffer_and_matches_reference_for_all_codings() {
        block_on(async {
            let dir = TempDir::new("compressed");
            let len = 3 * CHUNK + 4096;
            let data = compressible_bytes(len);
            let path = dir.write("big.html", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            for coding in Coding::ALL {
                let mut reference = encode::Stream::new(coding, Some(len as u64));
                let mut expected = Vec::new();
                for part in data.chunks(CHUNK) {
                    expected.extend_from_slice(reference.write(part));
                }
                expected.extend_from_slice(reference.finish());

                let mut d =
                    MockDownstream::new(b"GET /big.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let total = stream_compressed(
                    &mut d,
                    Arc::clone(&file),
                    len as u64,
                    coding,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(total, d.body.len() as u64, "{coding:?}");
                assert_eq!(d.body, expected, "{coding:?} exact wire output");
                assert!(d.body.len() < len / 10, "{coding:?} compression ratio");
                assert!(
                    d.chunk_ptrs.len() >= 2,
                    "{coding:?} expected multiple emitted chunks"
                );
                assert!(
                    d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]),
                    "{coding:?} compressed output buffer pointer changed across chunks: {:?}",
                    d.chunk_ptrs
                );
            }

            // Incompressible data forces the encoder output buffer past its
            // initial 16 KiB capacity and must still stream identically.
            let random = pseudo_random_bytes(3 * CHUNK + 512);
            let random_path = dir.write("random.txt", &random);
            let random_file = Arc::new(std::fs::File::open(&random_path).unwrap());
            for coding in [Coding::Gzip, Coding::Zstd] {
                let mut reference = encode::Stream::new(coding, Some(random.len() as u64));
                let mut expected = Vec::new();
                for part in random.chunks(CHUNK) {
                    expected.extend_from_slice(reference.write(part));
                }
                expected.extend_from_slice(reference.finish());

                let mut d =
                    MockDownstream::new(b"GET /random.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
                let total = stream_compressed(
                    &mut d,
                    Arc::clone(&random_file),
                    random.len() as u64,
                    coding,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
                assert_eq!(total, expected.len() as u64, "{coding:?}");
                assert_eq!(d.body, expected, "{coding:?} random parity");
            }
        });
    }

    #[test]
    fn mid_read_truncation_returns_unexpected_eof_for_identity_and_compressed() {
        block_on(async {
            let dir = TempDir::new("truncate");
            let full_len = 3 * CHUNK;
            let data = compressible_bytes(full_len);

            // Identity stream truncated after chunk 0.
            let id_path = dir.write("id.bin", &data);
            let id_file = Arc::new(std::fs::File::open(&id_path).unwrap());
            let trunc_path = id_path.clone();
            let mut d = MockDownstream::new(b"GET /id.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.hook = Some((
                0,
                Box::new(move || {
                    let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                    f.set_len(CHUNK as u64 + 100).unwrap();
                }),
            ));
            let err = stream(
                &mut d,
                Arc::clone(&id_file),
                0,
                full_len as u64,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            // Compressed stream truncated after chunk 0.
            let gz_path = dir.write("gz.html", &data);
            let gz_file = Arc::new(std::fs::File::open(&gz_path).unwrap());
            let trunc_path = gz_path.clone();
            let mut d = MockDownstream::new(b"GET /gz.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.hook = Some((
                0,
                Box::new(move || {
                    let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                    f.set_len(CHUNK as u64 + 100).unwrap();
                }),
            ));
            let err = stream_compressed(
                &mut d,
                Arc::clone(&gz_file),
                full_len as u64,
                Coding::Gzip,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

            // Direct `read_range_into` truncates `buf` to bytes actually read on EOF.
            let mut buf = vec![0xaa; 64];
            let err = read_range_into(&id_file, CHUNK as u64, 256, &mut buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(buf.len(), 100);
        });
    }

    #[test]
    fn slow_reader_times_out_for_identity_and_compressed_streams() {
        block_on(async {
            let dir = TempDir::new("slow");
            let full_len = 3 * CHUNK;
            let data = compressible_bytes(full_len);
            let path = dir.write("slow.html", &data);
            let file = Arc::new(std::fs::File::open(&path).unwrap());

            let mut d = MockDownstream::new(b"GET /slow.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.stall_after = Some(1);
            let started = std::time::Instant::now();
            let err = stream(
                &mut d,
                Arc::clone(&file),
                0,
                full_len as u64,
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));

            let mut d = MockDownstream::new(b"GET /slow.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
            d.stall_after = Some(1);
            let started = std::time::Instant::now();
            let err = stream_compressed(
                &mut d,
                Arc::clone(&file),
                full_len as u64,
                Coding::Gzip,
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn serve_cancels_pre_reset_and_mid_transfer_compressed_streams_cleanly() {
        block_on(async {
            let dir = TempDir::new("cancel");
            // Exceeds BUFFER_COMPRESS_LIMIT (1 MiB) so gzip takes `stream_compressed`.
            let big_len = 5 * CHUNK;
            let data = compressible_bytes(big_len);
            dir.write("huge.html", &data);

            let spec = FilesSpec {
                root: dir.path.clone(),
                try_files: Vec::new(),
                index: Vec::new(),
            };
            let encode = Encode {
                codings: vec![Coding::Gzip],
                minimum_length: 512,
            };
            let vars = RequestVars {
                path: "/huge.html",
                query: None,
                host: "app.test",
                scheme: "http",
                remote_host: "127.0.0.1",
            };
            let req = FileRequest {
                spec: &spec,
                path: b"/huge.html",
                encoded: "/huge.html",
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: Some(&encode),
            };

            // 1. Pre-cancelled stream stops before starting response or touching disk.
            let pre_shared = Arc::new(MuxShared::default());
            pre_shared.reset(0x8);
            let mut d = MockDownstream::new(
                b"GET /huge.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            d.cancel = Some(pre_shared);
            let outcome = serve(&mut d, &req).await.unwrap();
            assert_eq!(outcome.status, 499);
            assert!(!outcome.keep_alive);
            assert!(d.starts.is_empty());

            // 2. Mid-transfer cancellation aborts streaming compressed body cleanly.
            let mid_shared = Arc::new(MuxShared::default());
            let trigger = Arc::clone(&mid_shared);
            let mut d = MockDownstream::new(
                b"GET /huge.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
            );
            d.cancel = Some(mid_shared);
            d.stall_after = Some(1);
            d.hook = Some((0, Box::new(move || trigger.reset(0x8))));
            let outcome = serve(&mut d, &req).await.unwrap();
            assert_eq!(outcome.status, 499);
            assert!(!outcome.keep_alive);
            assert_eq!(d.starts, vec![(200, BodyLength::Unknown)]);
            assert_eq!(d.chunk_lens.len(), 1);
        });
    }
}
