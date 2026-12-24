use std::{
    fs::OpenOptions,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};

use caph_config::{Coding, Encode, FilesSpec, RequestVars};
use caph_files::{Conditions, FileIdentity, Outcome as FileOutcome};
use caph_http::h1::{Limits, RequestHead};

use super::{
    BUFFER_COMPRESS_LIMIT, FileCacheKey, FileRequest, H1_LARGE_CHUNK, H1_SINGLE_WRITE_LIMIT,
    INITIAL_STREAM_CHUNK, MAX_STREAM_CHUNK, MAX_TOMBSTONES, OwnedBody, REVALIDATE_INTERVAL,
    cache::{
        CacheHit, CacheLookup, CacheQuery, ENTRY_FIXED_OVERHEAD, FileCache, RevalidateGuard,
        SidecarState, TombstoneKey, current_cache, invalidate_cache, lock_cache, lookup_cache_at,
        update_cache, worker_cache_budget,
    },
    h1_static_chunk_size,
    resolve::{
        BlockingResult, LoadedFile, OwnedConditions, ResolveInput, SelectedRep, read_range_into,
        resolve_and_maybe_read, resolve_and_maybe_read_with_hook,
    },
    send::{send_loaded, stream, stream_compressed},
    serve, sidecar_slot,
};
use crate::{
    downstream::{
        BodyFailure, BodyLength, BodySink, BodySource, Cancellation, ConnInfo, Downstream,
        FieldSink, Fields, Next, NoBody, Protocol, ResponseStart,
    },
    encode,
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
    protocol: Protocol,
    cancel: Option<Arc<MuxShared>>,
    starts: Vec<(u16, BodyLength)>,
    body: Vec<u8>,
    chunk_ptrs: Vec<usize>,
    chunk_lens: Vec<usize>,
    shared_calls: usize,
    stall_after: Option<usize>,
    write_delay: Option<Duration>,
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
            protocol: Protocol::Http11,
            cancel: None,
            starts: Vec::new(),
            body: Vec::new(),
            chunk_ptrs: Vec::new(),
            chunk_lens: Vec::new(),
            shared_calls: 0,
            stall_after: None,
            write_delay: None,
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
        if let Some(delay) = self.write_delay {
            tokio::time::sleep(delay).await;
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

    async fn data_shared(&mut self, bytes: Arc<[u8]>) -> io::Result<()> {
        self.shared_calls += 1;
        self.data(&bytes).await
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
        self.protocol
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

    async fn start(&mut self, response: &ResponseStart<'_>, _fields: Fields<'_>) -> io::Result<()> {
        self.starts.push((response.status, response.length));
        Ok(())
    }
}

struct CaptureDownstream {
    inner: MockDownstream,
    headers: Vec<(String, String)>,
}

impl CaptureDownstream {
    fn new(raw_head: &[u8]) -> Self {
        CaptureDownstream {
            inner: MockDownstream::new(raw_head),
            headers: Vec::new(),
        }
    }

    fn with_protocol(raw_head: &[u8], protocol: Protocol) -> Self {
        let mut d = CaptureDownstream::new(raw_head);
        d.inner.protocol = protocol;
        d
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl BodySource for CaptureDownstream {
    fn try_next(&mut self) -> Result<Next<'_>, BodyFailure> {
        self.inner.try_next()
    }
    async fn fill(&mut self, idle: Duration) -> Result<(), BodyFailure> {
        self.inner.fill(idle).await
    }
    fn trailers(&self) -> &[u8] {
        self.inner.trailers()
    }
}

impl BodySink for CaptureDownstream {
    async fn data(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.inner.data(bytes).await
    }
    async fn data_shared(&mut self, bytes: Arc<[u8]>) -> io::Result<()> {
        self.inner.data_shared(bytes).await
    }
    async fn end(&mut self, trailers: &[u8]) -> io::Result<()> {
        self.inner.end(trailers).await
    }
}

impl Downstream for CaptureDownstream {
    type Body = NoBody;
    fn detach_body(&mut self) -> Option<Self::Body> {
        self.inner.detach_body()
    }
    fn head(&self) -> &RequestHead {
        self.inner.head()
    }
    fn info(&self) -> &ConnInfo {
        self.inner.info()
    }
    fn protocol(&self) -> Protocol {
        self.inner.protocol()
    }
    fn cancellation(&self) -> Cancellation {
        self.inner.cancellation()
    }
    async fn continue_100(&mut self) -> io::Result<()> {
        self.inner.continue_100().await
    }
    async fn discard_body(&mut self) -> bool {
        self.inner.discard_body().await
    }
    async fn interim(&mut self, status: u16, fields: Fields<'_>) -> io::Result<()> {
        self.inner.interim(status, fields).await
    }
    async fn start(&mut self, response: &ResponseStart<'_>, fields: Fields<'_>) -> io::Result<()> {
        struct VecSink<'a>(&'a mut Vec<(String, String)>);
        impl FieldSink for VecSink<'_> {
            fn field(&mut self, name: &[u8], value: &[u8]) {
                self.0.push((
                    String::from_utf8_lossy(name).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                ));
            }
        }
        self.headers.clear();
        fields(&mut VecSink(&mut self.headers));
        self.inner.start(response, fields).await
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

struct CacheResetGuard;

impl CacheResetGuard {
    fn new() -> CacheResetGuard {
        reset_thread_cache();
        CacheResetGuard
    }
}

impl Drop for CacheResetGuard {
    fn drop(&mut self) {
        reset_thread_cache();
    }
}

fn reset_thread_cache() {
    let cache_arc = current_cache();
    let mut c = lock_cache(&cache_arc);
    *c = FileCache::new(worker_cache_budget());
}

fn sample_loaded(
    path: &std::path::Path,
    body: &[u8],
    checked_at: Instant,
    start_seq: u64,
    done_seq: u64,
) -> LoadedFile {
    let file = std::fs::File::open(path).unwrap();
    let base_id = FileIdentity::from_metadata(&file.metadata().unwrap()).unwrap();
    let validators = caph_files::Validators::from_identity(&base_id);
    LoadedFile {
        checked_at,
        start_seq,
        done_seq,
        rewritten: false,
        base_id,
        base_path: path.to_path_buf(),
        content_type: caph_files::mime::content_type(path),
        base_body: OwnedBody::Memory(Arc::from(body)),
        base_cacheable: true,
        rep: SelectedRep::Identity {
            etag: validators.etag(),
            last_modified: validators.last_modified(),
        },
        outcome: FileOutcome::Full,
        missing_sidecars: 0,
    }
}

#[test]
fn identity_stream_reuses_single_buffer_across_large_file_exact_eof_and_ranges() {
    block_on(async {
        let dir = TempDir::new("identity");
        let ramp = INITIAL_STREAM_CHUNK + 2 * INITIAL_STREAM_CHUNK;
        let full_len = ramp + 3 * MAX_STREAM_CHUNK + 137;
        let data = pattern_bytes(full_len);
        let path = dir.write("large.bin", &data);
        let file = Arc::new(std::fs::File::open(&path).unwrap());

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
        assert_eq!(
            d.chunk_lens,
            vec![
                INITIAL_STREAM_CHUNK,
                2 * INITIAL_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                137,
            ]
        );
        // Once ramped to MAX_STREAM_CHUNK (chunk 2+), the buffer is reused without reallocating.
        assert!(d.chunk_ptrs[2..].windows(2).all(|w| w[0] == w[1]));

        let exact_len = ramp + 2 * MAX_STREAM_CHUNK;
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
        assert_eq!(
            d.chunk_lens,
            vec![
                INITIAL_STREAM_CHUNK,
                2 * INITIAL_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
            ]
        );
        assert_eq!(d.chunk_ptrs[2], d.chunk_ptrs[3]);

        let range_start = 12_345usize;
        let range_end = range_start + ramp + 2 * MAX_STREAM_CHUNK + 77;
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
        assert_eq!(
            d.chunk_lens,
            vec![
                INITIAL_STREAM_CHUNK,
                2 * INITIAL_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                MAX_STREAM_CHUNK,
                77,
            ]
        );
        assert!(d.chunk_ptrs[2..].windows(2).all(|w| w[0] == w[1]));

        let mut small_buf = Vec::new();
        read_range_into(&file, 100, 150, &mut small_buf).unwrap();
        assert_eq!(small_buf, &data[100..250]);
        assert!(small_buf.capacity() < INITIAL_STREAM_CHUNK);
        let mut d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let sent = stream(&mut d, Arc::clone(&file), 100, 250, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(sent, 150);
        assert_eq!(d.body, &data[100..250]);
        assert_eq!(d.chunk_lens, vec![150]);

        // Slow writes (>= 50 ms) keep the buffer at INITIAL_STREAM_CHUNK (16 KiB)
        // and never reallocate upward.
        let slow_len = 3 * INITIAL_STREAM_CHUNK + 500;
        let mut slow_d = MockDownstream::new(b"GET /large.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
        slow_d.write_delay = Some(Duration::from_millis(60));
        let sent = stream(
            &mut slow_d,
            Arc::clone(&file),
            0,
            slow_len as u64,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(sent, slow_len as u64);
        assert_eq!(slow_d.body, &data[..slow_len]);
        assert_eq!(
            slow_d.chunk_lens,
            vec![
                INITIAL_STREAM_CHUNK,
                INITIAL_STREAM_CHUNK,
                INITIAL_STREAM_CHUNK,
                500,
            ]
        );
        assert!(slow_d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]));
    });
}

fn reference_adaptive_compress(coding: Coding, data: &[u8]) -> Vec<u8> {
    let mut reference = encode::Stream::new(coding, Some(data.len() as u64));
    let mut expected = Vec::new();
    let mut chunk_size = INITIAL_STREAM_CHUNK;
    let mut offset = 0usize;
    loop {
        let want = (data.len() - offset).min(chunk_size);
        let done = offset + want == data.len();
        let out = reference.write_chunk(&data[offset..offset + want], done);
        if !out.is_empty() {
            expected.extend_from_slice(out);
            chunk_size = (chunk_size * 2).min(MAX_STREAM_CHUNK);
        }
        offset += want;
        if done {
            return expected;
        }
    }
}

#[test]
fn compressed_stream_reuses_output_buffer_and_matches_reference_for_all_codings() {
    block_on(async {
        let dir = TempDir::new("compressed");
        let len = 5 * MAX_STREAM_CHUNK + 4096;
        let data = compressible_bytes(len);
        let path = dir.write("big.html", &data);
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        for coding in Coding::ALL {
            let expected = reference_adaptive_compress(coding, &data);

            let mut d = MockDownstream::new(b"GET /big.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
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
            assert!(d.chunk_ptrs.len() >= 2);
            assert!(d.chunk_ptrs.windows(2).all(|w| w[0] == w[1]));
        }

        let random = pseudo_random_bytes(5 * MAX_STREAM_CHUNK + 512);
        let random_path = dir.write("random.txt", &random);
        let random_file = Arc::new(std::fs::File::open(&random_path).unwrap());
        for coding in [Coding::Gzip, Coding::Zstd] {
            let expected = reference_adaptive_compress(coding, &random);

            let mut d = MockDownstream::new(b"GET /random.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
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

        // Slow writes (>= 50 ms) keep stream_compressed at INITIAL_STREAM_CHUNK (16 KiB).
        let slow_random = pseudo_random_bytes(3 * INITIAL_STREAM_CHUNK);
        let slow_path = dir.write("slow_random.txt", &slow_random);
        let slow_file = Arc::new(std::fs::File::open(&slow_path).unwrap());
        let mut slow_ref = encode::Stream::new(Coding::Gzip, Some(slow_random.len() as u64));
        let mut slow_expected = Vec::new();
        for part in slow_random.chunks(INITIAL_STREAM_CHUNK) {
            slow_expected.extend_from_slice(slow_ref.write(part));
        }
        slow_expected.extend_from_slice(slow_ref.finish());

        let mut slow_d =
            MockDownstream::new(b"GET /slow_random.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        slow_d.write_delay = Some(Duration::from_millis(60));
        let total = stream_compressed(
            &mut slow_d,
            Arc::clone(&slow_file),
            slow_random.len() as u64,
            Coding::Gzip,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(total, slow_expected.len() as u64);
        assert_eq!(slow_d.body, slow_expected);
    });
}

#[test]
fn mid_read_truncation_returns_unexpected_eof_for_identity_and_compressed() {
    block_on(async {
        let dir = TempDir::new("truncate");
        let full_len = 4 * MAX_STREAM_CHUNK;
        let data = compressible_bytes(full_len);

        let id_path = dir.write("id.bin", &data);
        let id_file = Arc::new(std::fs::File::open(&id_path).unwrap());
        let trunc_path = id_path.clone();
        let mut d = MockDownstream::new(b"GET /id.bin HTTP/1.1\r\nHost: app.test\r\n\r\n");
        d.hook = Some((
            0,
            Box::new(move || {
                let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                f.set_len(INITIAL_STREAM_CHUNK as u64 + 100).unwrap();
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

        let gz_path = dir.write("gz.html", &data);
        let gz_file = Arc::new(std::fs::File::open(&gz_path).unwrap());
        let trunc_path = gz_path.clone();
        let mut d = MockDownstream::new(b"GET /gz.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
        d.hook = Some((
            0,
            Box::new(move || {
                let f = OpenOptions::new().write(true).open(&trunc_path).unwrap();
                f.set_len(INITIAL_STREAM_CHUNK as u64 + 100).unwrap();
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

        let mut buf = vec![0xaa; 64];
        let err =
            read_range_into(&id_file, INITIAL_STREAM_CHUNK as u64, 256, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(buf.len(), 100);
    });
}

#[test]
fn slow_reader_times_out_for_identity_and_compressed_streams() {
    block_on(async {
        let dir = TempDir::new("slow");
        let full_len = 4 * MAX_STREAM_CHUNK;
        let data = compressible_bytes(full_len);
        let path = dir.write("slow.html", &data);
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        let mut d = MockDownstream::new(b"GET /slow.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
        d.stall_after = Some(1);
        let started = Instant::now();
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
        let started = Instant::now();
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
        let big_len = BUFFER_COMPRESS_LIMIT as usize + 4 * MAX_STREAM_CHUNK;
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
            cache_key: None,
        };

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

#[test]
fn serves_precompressed_sidecars_head_304_range_and_large_streaming() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("sidecars-e2e");
        let orig = b"console.log('original javascript payload');";
        let br = b"PRECOMPRESSED_BROTLI_DATA";
        let gz = b"PRECOMPRESSED_GZIP_DATA_LONGER";
        dir.write("app.js", orig);
        dir.write("app.js.br", br);
        dir.write("app.js.gz", gz);

        let large_orig = pattern_bytes(600 * 1024);
        let large_br = pattern_bytes(540 * 1024);
        dir.write("bundle.js", &large_orig);
        dir.write("bundle.js.br", &large_br);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: vec!["index.html".to_owned()],
        };
        let vars = RequestVars {
            path: "/app.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 1,
            generation: 99,
            site: 0,
            route: 0,
        };
        let req_for = |path: &'static [u8], encoded: &'static str| FileRequest {
            spec: &spec,
            path,
            encoded,
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };

        let mut d = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=1, gzip;q=0.8\r\n\r\n",
        );
        let out = serve(&mut d, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.bytes_out, br.len() as u64);
        assert_eq!(d.inner.body, br);
        assert_eq!(d.header("content-encoding"), Some("br"));
        assert_eq!(
            d.header("content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(d.header("vary"), Some("Accept-Encoding"));
        assert!(d.header("accept-ranges").is_none());
        let br_etag = d.header("etag").unwrap().to_owned();
        assert!(br_etag.ends_with("-p-br\""), "{br_etag}");
        // 128-bit hex digest (32 chars) + "-p-br" + 2 quotes = 39 chars.
        assert_eq!(br_etag.len(), 39, "128-bit sidecar ETag: {br_etag}");

        let mut d2 = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=1, gzip;q=0.8\r\n\r\n",
        );
        let out2 = serve(&mut d2, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(out2.status, 200);
        assert_eq!(d2.inner.body, br);
        assert_eq!(d2.header("content-encoding"), Some("br"));

        let mut d_gz = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br;q=0, gzip\r\n\r\n",
        );
        serve(&mut d_gz, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(d_gz.inner.body, gz);
        assert_eq!(d_gz.header("content-encoding"), Some("gzip"));

        let mut d_id = CaptureDownstream::new(b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d_id, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(d_id.inner.body, orig);
        assert!(d_id.header("content-encoding").is_none());
        assert_eq!(d_id.header("accept-ranges"), Some("bytes"));

        let mut d_head = CaptureDownstream::new(
            b"HEAD /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out_head = serve(&mut d_head, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(out_head.status, 200);
        assert_eq!(out_head.bytes_out, 0);
        assert!(d_head.inner.body.is_empty());
        assert_eq!(d_head.header("content-encoding"), Some("br"));
        assert_eq!(
            d_head.inner.starts,
            vec![(200, BodyLength::Known(br.len() as u64))]
        );

        let inm = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {br_etag}\r\n\r\n"
        );
        let mut d_304 = CaptureDownstream::new(inm.as_bytes());
        let out_304 = serve(&mut d_304, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(out_304.status, 304);
        assert_eq!(d_304.header("etag"), Some(br_etag.as_str()));
        assert!(d_304.inner.body.is_empty());

        let mut d_range = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-6\r\n\r\n",
        );
        let out_range = serve(&mut d_range, &req_for(b"/app.js", "/app.js"))
            .await
            .unwrap();
        assert_eq!(out_range.status, 206);
        assert_eq!(d_range.inner.body, b"console");
        assert!(d_range.header("content-encoding").is_none());

        for _ in 0..2 {
            let mut d_big = CaptureDownstream::new(
                b"GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
            );
            let out_big = serve(&mut d_big, &req_for(b"/bundle.js", "/bundle.js"))
                .await
                .unwrap();
            assert_eq!(out_big.status, 200);
            assert_eq!(out_big.bytes_out, large_br.len() as u64);
            assert_eq!(d_big.inner.body, large_br);
            assert_eq!(d_big.header("content-encoding"), Some("br"));
        }
    });
}

#[test]
fn same_length_same_second_replacement_changes_strong_etag_for_base_and_sidecar() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("same-sec-etag");
        let base_path = dir.write("app.js", b"BASE_AAAA_123456");
        let br_path = dir.write("app.js.br", b"BR_AAAA_123456");
        let t_fixed = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        for p in [&base_path, &br_path] {
            OpenOptions::new()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(t_fixed)
                .unwrap();
        }

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/app.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 31,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/app.js",
            encoded: "/app.js",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        // Zero TTL forces disk revalidation on every request without wall-clock sleeps.
        lock_cache(&current_cache()).revalidate = Duration::ZERO;

        // 1. Capture strong ETags for identity and br V1.
        let mut d_id1 = CaptureDownstream::new(b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d_id1, &req).await.unwrap();
        let etag_id1 = d_id1.header("etag").unwrap().to_owned();
        assert_eq!(d_id1.inner.body, b"BASE_AAAA_123456");

        let mut d_br1 = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        serve(&mut d_br1, &req).await.unwrap();
        let etag_br1 = d_br1.header("etag").unwrap().to_owned();
        assert_eq!(d_br1.inner.body, b"BR_AAAA_123456");

        // 2. Replace base file with EQUAL-LENGTH bytes and IDENTICAL whole-second mtime.
        let tmp_base = dir.path.join("app.js.tmp");
        std::fs::write(&tmp_base, b"BASE_BBBB_123456").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&tmp_base)
            .unwrap()
            .set_modified(t_fixed)
            .unwrap();
        std::fs::rename(&tmp_base, &base_path).unwrap();

        let inm_id =
            format!("GET /app.js HTTP/1.1\r\nHost: app.test\r\nIf-None-Match: {etag_id1}\r\n\r\n");
        let mut d_id2 = CaptureDownstream::new(inm_id.as_bytes());
        let out_id2 = serve(&mut d_id2, &req).await.unwrap();
        assert_eq!(
            out_id2.status, 200,
            "same-length same-second base replacement must not return 304"
        );
        assert_eq!(d_id2.inner.body, b"BASE_BBBB_123456");
        let etag_id2 = d_id2.header("etag").unwrap().to_owned();
        assert_ne!(etag_id2, etag_id1);

        let im_id =
            format!("GET /app.js HTTP/1.1\r\nHost: app.test\r\nIf-Match: {etag_id1}\r\n\r\n");
        let mut d_id_412 = CaptureDownstream::new(im_id.as_bytes());
        assert_eq!(serve(&mut d_id_412, &req).await.unwrap().status, 412);

        // 3. Replace sidecar with EQUAL-LENGTH bytes and IDENTICAL whole-second mtime.
        let tmp_br = dir.path.join("app.js.br.tmp");
        std::fs::write(&tmp_br, b"BR_BBBB_123456").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&tmp_br)
            .unwrap()
            .set_modified(t_fixed)
            .unwrap();
        std::fs::rename(&tmp_br, &br_path).unwrap();

        let inm_br = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_br1}\r\n\r\n"
        );
        let mut d_br2 = CaptureDownstream::new(inm_br.as_bytes());
        let out_br2 = serve(&mut d_br2, &req).await.unwrap();
        assert_eq!(
            out_br2.status, 200,
            "same-length same-second sidecar replacement must not return 304"
        );
        assert_eq!(d_br2.inner.body, b"BR_BBBB_123456");
        let etag_br2 = d_br2.header("etag").unwrap().to_owned();
        assert_ne!(etag_br2, etag_br1);

        let im_br = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Match: {etag_br1}\r\n\r\n"
        );
        let mut d_br_412 = CaptureDownstream::new(im_br.as_bytes());
        assert_eq!(serve(&mut d_br_412, &req).await.unwrap().status, 412);
    });
}

#[test]
fn bounded_revalidation_lease_cancellation_max_stale_and_fail_closed_disk_error() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("lease-deterministic");
        dir.write("app.js", b"ORIG_JS");
        dir.write("app.js.br", b"BR_PAYLOAD");

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/app.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 3,
            generation: 888,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/app.js",
            encoded: "/app.js",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };

        let cache = current_cache();
        {
            let mut c = lock_cache(&cache);
            c.revalidate = Duration::from_secs(1);
            c.max_stale_age = Duration::from_secs(2);
        }

        // Warm the entry on this worker thread.
        let mut d1 = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        serve(&mut d1, &req).await.unwrap();
        assert_eq!(d1.inner.body, b"BR_PAYLOAD");

        let t0 = lock_cache(&cache)
            .entries
            .values()
            .next()
            .unwrap()
            .base_checked_at;

        let cond = Conditions {
            method: b"GET",
            ..Conditions::default()
        };
        let query = CacheQuery {
            key,
            path: b"/app.js",
            head_only: false,
            can_stream: true,
            conditions: &cond,
            accept_encoding: Some(b"br"),
            encode: None,
            sidecar_cands: &[Coding::Br],
        };

        // Deterministic `Instant` injection (no wall-clock sleeps):
        // At t0 + 1.1s (between REVALIDATE_INTERVAL=1s and MAX_STALE_AGE=2s):
        let t_stale = t0 + Duration::from_millis(1100);
        let guard1 = match lookup_cache_at(&cache, &query, t_stale) {
            CacheLookup::Miss {
                hint: Some(_),
                guard: Some(g),
            } => g,
            _ => panic!("expected Miss with hint and RevalidateGuard"),
        };
        let token1 = guard1.token;

        // Concurrent caller while guard1 holds the 250ms lease gets an instant stale hit.
        assert!(matches!(
            lookup_cache_at(&cache, &query, t_stale + Duration::from_millis(50)),
            CacheLookup::Hit(CacheHit::Full {
                coding: Some(Coding::Br),
                ..
            })
        ));

        // Dropping guard1 (cancellation) immediately clears its token.
        drop(guard1);
        let guard2 = match lookup_cache_at(&cache, &query, t_stale + Duration::from_millis(60)) {
            CacheLookup::Miss { guard: Some(g), .. } => g,
            _ => panic!("expected immediate Miss after guard1 drop"),
        };
        assert_ne!(guard2.token, token1);

        // Dropping a stale guard with an older token must NOT clear guard2's active lease.
        drop(RevalidateGuard {
            cache: Arc::clone(&cache),
            key,
            path: Box::from(&b"/app.js"[..]),
            token: token1,
            active: true,
        });
        assert!(matches!(
            lookup_cache_at(&cache, &query, t_stale + Duration::from_millis(70)),
            CacheLookup::Hit(CacheHit::Full {
                coding: Some(Coding::Br),
                ..
            })
        ));
        drop(guard2);

        // Past MAX_STALE_AGE (t0 + 2.1s), stale serving stops even while guard3 is active.
        let t_expired = t0 + Duration::from_millis(2100);
        let guard3 = match lookup_cache_at(&cache, &query, t_expired) {
            CacheLookup::Miss { guard: Some(g), .. } => g,
            _ => panic!("expected Miss past MAX_STALE_AGE"),
        };
        assert!(matches!(
            lookup_cache_at(&cache, &query, t_expired + Duration::from_millis(10)),
            CacheLookup::Miss { guard: None, .. }
        ));
        drop(guard3);

        // Persistent disk error (deleted root) fails closed: returns 500 AND
        // invalidates the cached entry immediately.
        lock_cache(&cache).revalidate = Duration::ZERO;
        std::fs::remove_dir_all(&dir.path).unwrap();
        let mut d_err = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out_err = serve(&mut d_err, &req).await.unwrap();
        assert_eq!(out_err.status, 500);
        {
            let c = lock_cache(&cache);
            assert_eq!(c.entries.len(), 0, "disk error must evict cached entry");
            assert_eq!(c.total_bytes, 0);
        }
    });
}

#[test]
fn cross_thread_guard_drop_publish_and_invalidation_target_origin_cache_only() {
    let dir = TempDir::new("cross-thread");
    let v1_path = dir.write("v1.txt", b"VERSION_ONE");
    let v2_path = dir.write("v2.txt", b"VERSION_TWO_LONGER");

    let key = FileCacheKey {
        instance: 40,
        generation: 1,
        site: 0,
        route: 0,
    };
    let t0 = Instant::now();
    let loaded_v1 = sample_loaded(&v1_path, b"VERSION_ONE", t0, 10, 11);
    let loaded_v2 = sample_loaded(&v2_path, b"VERSION_TWO_LONGER", t0, 20, 21);

    // Cache A lives on thread A; Cache B lives on thread B.
    let cache_a = Arc::new(Mutex::new(FileCache::new(worker_cache_budget())));
    update_cache(&cache_a, key, b"/app.js", &loaded_v1, &[], &[], None);

    let cond = Conditions {
        method: b"GET",
        ..Conditions::default()
    };
    let query = CacheQuery {
        key,
        path: b"/app.js",
        head_only: false,
        can_stream: true,
        conditions: &cond,
        accept_encoding: None,
        encode: None,
        sidecar_cands: &[],
    };

    // Acquire lease on cache A (token = 1).
    let guard_a = match lookup_cache_at(
        &cache_a,
        &query,
        t0 + REVALIDATE_INTERVAL + Duration::from_secs(1),
    ) {
        CacheLookup::Miss { guard: Some(g), .. } => g,
        _ => panic!("expected lease on cache A"),
    };
    assert_eq!(guard_a.token, 1);

    // Migrate `guard_a` and `cache_a` onto OS thread B, which has its own
    // thread-local cache B with an identical `(key, path)` and identical token `1`.
    let cache_a_for_b = Arc::clone(&cache_a);
    let v1_for_b = v1_path.clone();
    let handle = std::thread::spawn(move || {
        let cache_b = current_cache();
        *lock_cache(&cache_b) = FileCache::new(worker_cache_budget());
        let loaded_b = sample_loaded(&v1_for_b, b"VERSION_ONE", t0, 10, 11);
        update_cache(&cache_b, key, b"/app.js", &loaded_b, &[], &[], None);

        let cond_b = Conditions {
            method: b"GET",
            ..Conditions::default()
        };
        let query_b = CacheQuery {
            key,
            path: b"/app.js",
            head_only: false,
            can_stream: true,
            conditions: &cond_b,
            accept_encoding: None,
            encode: None,
            sidecar_cands: &[],
        };
        let guard_b = match lookup_cache_at(
            &cache_b,
            &query_b,
            t0 + REVALIDATE_INTERVAL + Duration::from_secs(1),
        ) {
            CacheLookup::Miss { guard: Some(g), .. } => g,
            _ => panic!("expected lease on cache B"),
        };
        assert_eq!(guard_b.token, 1, "same numeric token on distinct thread");

        // 1. Dropping guard_a on thread B clears ONLY cache A's lease, never cache B's.
        drop(guard_a);
        assert!(
            lock_cache(&cache_a_for_b)
                .entries
                .values()
                .next()
                .unwrap()
                .inflight
                .is_none(),
            "cache A lease must clear on cross-thread drop"
        );
        assert!(
            lock_cache(&cache_b)
                .entries
                .values()
                .next()
                .unwrap()
                .inflight
                .is_some_and(|(t, _)| t == 1),
            "cache B lease must remain untouched"
        );

        // 2. Publishing V2 to cache A from thread B updates ONLY cache A.
        update_cache(&cache_a_for_b, key, b"/app.js", &loaded_v2, &[], &[], None);
        assert_eq!(
            lock_cache(&cache_a_for_b)
                .entries
                .values()
                .next()
                .unwrap()
                .identity
                .as_deref(),
            Some(&b"VERSION_TWO_LONGER"[..])
        );
        assert_eq!(
            lock_cache(&cache_b)
                .entries
                .values()
                .next()
                .unwrap()
                .identity
                .as_deref(),
            Some(&b"VERSION_ONE"[..])
        );

        // 3. Invalidating cache A from thread B evicts ONLY cache A.
        invalidate_cache(&cache_a_for_b, key, b"/app.js", 30, None);
        assert!(lock_cache(&cache_a_for_b).entries.is_empty());
        assert_eq!(lock_cache(&cache_b).entries.len(), 1);

        drop(guard_b);
        *lock_cache(&cache_b) = FileCache::new(worker_cache_budget());
    });
    handle.join().unwrap();
}

#[test]
fn completion_ordering_tombstones_prevent_resurrection_and_stale_wipes() {
    let dir = TempDir::new("tombstone-order");
    let v1_path = dir.write("v1.txt", b"V1");
    let v2_path = dir.write("v2.txt", b"V2_NEW");

    let key = FileCacheKey {
        instance: 41,
        generation: 1,
        site: 0,
        route: 0,
    };
    let t0 = Instant::now();

    // (a) Delayed V1 [1, 2] after NotFound [3, 4] is rejected (no resurrection).
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));
    let v1 = sample_loaded(&v1_path, b"V1", t0, 1, 2);
    invalidate_cache(&cache, key, b"/a", 4, None);
    update_cache(&cache, key, b"/a", &v1, &[], &[], None);
    assert!(
        lock_cache(&cache).entries.is_empty(),
        "delayed V1 [1,2] after NotFound [3,4] must not resurrect"
    );

    // (b) Delayed NotFound [1, 2] after newer V2 [3, 4] does NOT evict V2.
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));
    let v2 = sample_loaded(&v2_path, b"V2_NEW", t0, 3, 4);
    update_cache(&cache, key, b"/b", &v2, &[], &[], None);
    invalidate_cache(&cache, key, b"/b", 2, None);
    assert_eq!(
        lock_cache(&cache).entries.len(),
        1,
        "delayed NotFound [1,2] must not evict newer V2 [3,4]"
    );

    // (c1) Overlapping V1 [1, 4] + NotFound [2, 3]: V1 publishes first, then NotFound.
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));
    let v1_overlap = sample_loaded(&v1_path, b"V1", t0, 1, 4);
    update_cache(&cache, key, b"/c", &v1_overlap, &[], &[], None);
    invalidate_cache(&cache, key, b"/c", 3, None);
    assert!(
        lock_cache(&cache).entries.is_empty(),
        "overlapping V1[1,4] then NotFound[2,3] must end absent"
    );

    // (c2) Overlapping V1 [1, 4] + NotFound [2, 3]: NotFound arrives first, then V1.
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));
    invalidate_cache(&cache, key, b"/c", 3, None);
    update_cache(&cache, key, b"/c", &v1_overlap, &[], &[], None);
    assert!(
        lock_cache(&cache).entries.is_empty(),
        "overlapping NotFound[2,3] then V1[1,4] must end absent"
    );

    // (d) Tombstone cap (MAX_TOMBSTONES = 256) trims min-seq and raises tombstone_floor.
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));
    for i in 0..MAX_TOMBSTONES {
        let p = format!("/gone-{i}");
        invalidate_cache(&cache, key, p.as_bytes(), 10 + i as u64, None);
    }
    {
        let c = lock_cache(&cache);
        assert_eq!(c.tombstones.len(), MAX_TOMBSTONES);
        assert_eq!(c.tombstone_floor, 0);
    }
    invalidate_cache(
        &cache,
        key,
        b"/gone-overflow",
        10 + MAX_TOMBSTONES as u64,
        None,
    );
    {
        let c = lock_cache(&cache);
        assert_eq!(c.tombstones.len(), MAX_TOMBSTONES);
        assert_eq!(c.tombstone_floor, 10);
    }
    // Late publish with start_seq <= tombstone_floor (10) is rejected even for evicted slot.
    let zombie = sample_loaded(&v1_path, b"V1", t0, 10, 11);
    update_cache(&cache, key, b"/gone-0", &zombie, &[], &[], None);
    assert!(lock_cache(&cache).entries.is_empty());

    // Fresh publish with start_seq > tombstone_floor succeeds.
    let fresh = sample_loaded(&v2_path, b"V2_NEW", t0, 11, 12);
    update_cache(&cache, key, b"/fresh", &fresh, &[], &[], None);
    assert_eq!(lock_cache(&cache).entries.len(), 1);
}

#[test]
fn post_read_fstat_mismatch_retries_to_consistent_snapshot_or_fails_closed() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("post-read-retry");
        let file_path = dir.write("live.txt", b"INITIAL_V1");

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let owned_cond = OwnedConditions {
            method: Box::from(&b"GET"[..]),
            if_match: None,
            if_none_match: None,
            if_modified_since: None,
            if_unmodified_since: None,
            range: None,
            if_range: None,
        };

        // (a) Concurrent in-place edit during attempt 0 -> retry on attempt 1
        // succeeds with fresh, mutually consistent metadata + bytes + ETag.
        let edit_path = file_path.clone();
        let mut attempts_seen = 0usize;
        let outcome = resolve_and_maybe_read_with_hook(
            &ResolveInput {
                spec: &spec,
                path: b"/live.txt",
                sidecar_cands: &[],
                conditions: &owned_cond,
                accept_encoding: None,
                encode: None,
                can_stream: true,
                hint: None,
            },
            |attempt| {
                attempts_seen += 1;
                if attempt == 0 {
                    // Mutate in place between open and read so post-read fstat differs.
                    std::fs::write(&edit_path, b"UPDATED_V2_CONSISTENT").unwrap();
                }
            },
        );
        assert_eq!(attempts_seen, 2, "should retry once and succeed");
        let BlockingResult::File(loaded) = outcome.result.unwrap() else {
            panic!("expected File");
        };
        assert_eq!(loaded.base_id.len, b"UPDATED_V2_CONSISTENT".len() as u64);
        match loaded.base_body {
            OwnedBody::Memory(ref bytes) => assert_eq!(bytes.as_ref(), b"UPDATED_V2_CONSISTENT"),
            _ => panic!("expected verified OwnedBody::Memory"),
        }
        assert!(loaded.base_cacheable);

        // (b) Persistent concurrent edit on every attempt -> fails closed after
        // MAX_STABLE_READ_ATTEMPTS without inserting obsolete metadata into cache.
        let cache = current_cache();
        let key = FileCacheKey {
            instance: 42,
            generation: 1,
            site: 0,
            route: 0,
        };
        update_cache(&cache, key, b"/live.txt", &loaded, &[], &[], None);
        assert_eq!(lock_cache(&cache).entries.len(), 1);

        let edit_path2 = file_path.clone();
        let mut persistent_attempts = 0usize;
        let fail_outcome = resolve_and_maybe_read_with_hook(
            &ResolveInput {
                spec: &spec,
                path: b"/live.txt",
                sidecar_cands: &[],
                conditions: &owned_cond,
                accept_encoding: None,
                encode: None,
                can_stream: true,
                hint: None,
            },
            |attempt| {
                persistent_attempts += 1;
                let next = format!("CHURN_{attempt}_{}", "z".repeat(attempt + 5));
                std::fs::write(&edit_path2, next).unwrap();
            },
        );
        assert_eq!(persistent_attempts, 3);
        let err = fail_outcome
            .result
            .err()
            .expect("persistent concurrent mutation must fail closed");
        assert!(err.to_string().contains("file modified concurrently"));

        // Invalidating on failure removes the old entry and records a tombstone;
        // obsolete metadata is NEVER published.
        invalidate_cache(&cache, key, b"/live.txt", fail_outcome.done_seq, None);
        assert!(
            lock_cache(&cache).entries.is_empty(),
            "persistent mutation must invalidate cache and never publish stale metadata"
        );
    });
}

#[test]
fn eviction_replacement_and_out_of_order_completion_preserve_owned_body_and_order() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("mid-reval");
        let base_v1 = b"BASE_V1_BODY";
        let br_v1 = b"BROTLI_V1_PAYLOAD";
        dir.write("app.js", base_v1);
        dir.write("app.js.br", br_v1);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/app.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 4,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/app.js",
            encoded: "/app.js",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        let cache = current_cache();

        // 1. Warm cache with V1.
        let mut d = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        serve(&mut d, &req).await.unwrap();
        assert_eq!(d.inner.body, br_v1);

        let t0 = lock_cache(&cache)
            .entries
            .values()
            .next()
            .unwrap()
            .base_checked_at;
        let cond = Conditions {
            method: b"GET",
            ..Conditions::default()
        };
        let (hint, mut guard) = match lookup_cache_at(
            &cache,
            &CacheQuery {
                key,
                path: b"/app.js",
                head_only: false,
                can_stream: true,
                conditions: &cond,
                accept_encoding: Some(b"br"),
                encode: None,
                sidecar_cands: &[Coding::Br],
            },
            t0 + REVALIDATE_INTERVAL + Duration::from_millis(50),
        ) {
            CacheLookup::Miss {
                hint: Some(h),
                guard: Some(g),
            } => (h, g),
            _ => panic!("expected Miss with owning hint"),
        };

        // Mid-flight LRU eviction BEFORE blocking work finishes!
        lock_cache(&cache).remove_entry(key, b"/app.js");

        let owned_cond = OwnedConditions {
            method: Box::from(&b"GET"[..]),
            if_match: None,
            if_none_match: None,
            if_modified_since: None,
            if_unmodified_since: None,
            range: None,
            if_range: None,
        };
        let BlockingResult::File(loaded_v1) = resolve_and_maybe_read(&ResolveInput {
            spec: &spec,
            path: b"/app.js",
            sidecar_cands: &[Coding::Br],
            conditions: &owned_cond,
            accept_encoding: Some(b"br"),
            encode: None,
            can_stream: true,
            hint: Some(hint),
        })
        .result
        .unwrap() else {
            panic!("expected File");
        };
        update_cache(
            &cache,
            key,
            b"/app.js",
            &loaded_v1,
            &[Coding::Br],
            &[],
            Some(guard.token),
        );
        guard.disarm();

        let mut d_evict = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out = send_loaded(&mut d_evict, &req, false, *loaded_v1)
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.bytes_out, br_v1.len() as u64);
        assert_eq!(d_evict.inner.body, br_v1);
        assert_eq!(
            d_evict.inner.starts,
            vec![(200, BodyLength::Known(br_v1.len() as u64))]
        );

        // 2. Out-of-order completion: older V1 finishes AFTER newer V2 updates cache.
        let BlockingResult::File(older_v1) = resolve_and_maybe_read(&ResolveInput {
            spec: &spec,
            path: b"/app.js",
            sidecar_cands: &[Coding::Br],
            conditions: &owned_cond,
            accept_encoding: Some(b"br"),
            encode: None,
            can_stream: true,
            hint: None,
        })
        .result
        .unwrap() else {
            panic!("expected File V1");
        };

        let br_v2 = b"BROTLI_V2_MUCH_LONGER_PAYLOAD_DATA";
        let tmp_base = dir.path.join("app.js.tmp");
        let tmp_br = dir.path.join("app.js.br.tmp");
        std::fs::write(&tmp_base, b"BASE_V2_DIFFERENT_LENGTH_BODY").unwrap();
        std::fs::write(&tmp_br, br_v2).unwrap();
        std::fs::rename(&tmp_base, dir.path.join("app.js")).unwrap();
        std::fs::rename(&tmp_br, dir.path.join("app.js.br")).unwrap();

        let BlockingResult::File(newer_v2) = resolve_and_maybe_read(&ResolveInput {
            spec: &spec,
            path: b"/app.js",
            sidecar_cands: &[Coding::Br],
            conditions: &owned_cond,
            accept_encoding: Some(b"br"),
            encode: None,
            can_stream: true,
            hint: None,
        })
        .result
        .unwrap() else {
            panic!("expected File V2");
        };
        assert!(newer_v2.start_seq > older_v1.start_seq);

        update_cache(&cache, key, b"/app.js", &newer_v2, &[Coding::Br], &[], None);
        update_cache(&cache, key, b"/app.js", &older_v1, &[Coding::Br], &[], None);

        let mut d_old = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out_old = send_loaded(&mut d_old, &req, false, *older_v1)
            .await
            .unwrap();
        assert_eq!(out_old.bytes_out, br_v1.len() as u64);
        assert_eq!(d_old.inner.body, br_v1);

        let mut d_cur = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out_cur = serve(&mut d_cur, &req).await.unwrap();
        assert_eq!(out_cur.status, 200);
        assert_eq!(out_cur.bytes_out, br_v2.len() as u64);
        assert_eq!(d_cur.inner.body, br_v2);

        // 3. Pre-header body verification fails closed BEFORE writing any head.
        let broken = LoadedFile {
            checked_at: Instant::now(),
            start_seq: 999,
            done_seq: 1000,
            rewritten: false,
            base_id: newer_v2.base_id,
            base_path: newer_v2.base_path.clone(),
            content_type: newer_v2.content_type,
            base_body: OwnedBody::Empty,
            base_cacheable: false,
            rep: SelectedRep::Identity {
                etag: "\"test\"".to_owned(),
                last_modified: "Mon, 21 Sep 2026 14:13:20 GMT".to_owned(),
            },
            outcome: FileOutcome::Full,
            missing_sidecars: 0,
        };
        let mut d_broken =
            CaptureDownstream::new(b"GET /app.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let err = send_loaded(&mut d_broken, &req, false, broken)
            .await
            .err()
            .expect("expected pre-header body unavailable error");
        assert!(err.to_string().contains("file body unavailable"));
        assert!(d_broken.inner.starts.is_empty());
    });
}

#[test]
fn independent_sidecar_replacement_validators_and_stale_sidecar_skip() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("sidecar-validators");
        let base_path = dir.write("app.js", b"console.log('base');");
        let br_path = dir.write("app.js.br", b"BROTLI_V1");
        let gz_path = dir.write("app.js.gz", b"GZIP_V1_DATA");

        let t_base = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let t_sc1 = UNIX_EPOCH + Duration::from_secs(1_790_000_010);
        let t_sc2 = UNIX_EPOCH + Duration::from_secs(1_790_000_030);
        let t_stale = UNIX_EPOCH + Duration::from_secs(1_789_999_990);
        for (p, t) in [(&base_path, t_base), (&br_path, t_sc1), (&gz_path, t_sc1)] {
            OpenOptions::new()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(t)
                .unwrap();
        }

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/app.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 5,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/app.js",
            encoded: "/app.js",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        lock_cache(&current_cache()).revalidate = Duration::ZERO;

        let mut d_br = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        serve(&mut d_br, &req).await.unwrap();
        assert_eq!(d_br.inner.body, b"BROTLI_V1");
        let etag_br_v1 = d_br.header("etag").unwrap().to_owned();
        let lm_br_v1 = d_br.header("last-modified").unwrap().to_owned();
        assert!(etag_br_v1.ends_with("-p-br\""), "{etag_br_v1}");

        let mut d_gz = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        serve(&mut d_gz, &req).await.unwrap();
        assert_eq!(d_gz.inner.body, b"GZIP_V1_DATA");
        let etag_gz_v1 = d_gz.header("etag").unwrap().to_owned();
        assert!(etag_gz_v1.ends_with("-p-gzip\""), "{etag_gz_v1}");
        assert_ne!(etag_br_v1, etag_gz_v1);

        let cross_inm = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_gz_v1}\r\n\r\n"
        );
        let mut d_cross = CaptureDownstream::new(cross_inm.as_bytes());
        let out_cross = serve(&mut d_cross, &req).await.unwrap();
        assert_eq!(out_cross.status, 200);
        assert_eq!(d_cross.inner.body, b"BROTLI_V1");

        let im_ok = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Match: {etag_br_v1}\r\n\r\n"
        );
        let mut d_im_ok = CaptureDownstream::new(im_ok.as_bytes());
        assert_eq!(serve(&mut d_im_ok, &req).await.unwrap().status, 200);

        let im_bad = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Match: {etag_gz_v1}\r\n\r\n"
        );
        let mut d_im_bad = CaptureDownstream::new(im_bad.as_bytes());
        assert_eq!(serve(&mut d_im_bad, &req).await.unwrap().status, 412);

        let tmp_br = dir.path.join("app.js.br.v2");
        std::fs::write(&tmp_br, b"BROTLI_V2_UPDATED").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&tmp_br)
            .unwrap()
            .set_modified(t_sc2)
            .unwrap();
        std::fs::rename(&tmp_br, &br_path).unwrap();

        let old_inm = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_br_v1}\r\n\r\n"
        );
        let mut d_v2 = CaptureDownstream::new(old_inm.as_bytes());
        let out_v2 = serve(&mut d_v2, &req).await.unwrap();
        assert_eq!(out_v2.status, 200);
        assert_eq!(d_v2.inner.body, b"BROTLI_V2_UPDATED");
        let etag_br_v2 = d_v2.header("etag").unwrap().to_owned();
        let lm_br_v2 = d_v2.header("last-modified").unwrap().to_owned();
        assert_ne!(etag_br_v2, etag_br_v1);
        assert_ne!(lm_br_v2, lm_br_v1);

        let new_inm = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-None-Match: {etag_br_v2}\r\n\r\n"
        );
        let mut d_304 = CaptureDownstream::new(new_inm.as_bytes());
        assert_eq!(serve(&mut d_304, &req).await.unwrap().status, 304);

        let old_ims = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: {lm_br_v1}\r\n\r\n"
        );
        let mut d_ims_200 = CaptureDownstream::new(old_ims.as_bytes());
        assert_eq!(serve(&mut d_ims_200, &req).await.unwrap().status, 200);

        let new_ims = format!(
            "GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: {lm_br_v2}\r\n\r\n"
        );
        let mut d_ims_304 = CaptureDownstream::new(new_ims.as_bytes());
        assert_eq!(serve(&mut d_ims_304, &req).await.unwrap().status, 304);

        OpenOptions::new()
            .write(true)
            .open(&br_path)
            .unwrap()
            .set_modified(t_stale)
            .unwrap();
        let mut d_stale = CaptureDownstream::new(
            b"GET /app.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br, gzip\r\n\r\n",
        );
        let out_stale = serve(&mut d_stale, &req).await.unwrap();
        assert_eq!(out_stale.status, 200);
        assert_eq!(d_stale.header("content-encoding"), Some("gzip"));
        assert_eq!(d_stale.inner.body, b"GZIP_V1_DATA");
    });
}

#[test]
fn tight_budget_realistic_accounting_sparse_shrink_generation_instance_and_rewritten_skip() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("budget-lru");
        let body_150 = vec![b'x'; 150];
        dir.write("p1.txt", &body_150);
        dir.write("p2.txt", &body_150);
        dir.write("p3.txt", &body_150);
        dir.write("r2.txt", &body_150);
        dir.write("huge.txt", &vec![b'h'; 4096]);
        dir.write("index.html", b"SPA_INDEX");

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: vec!["index.html".to_owned()],
        };
        let vars = RequestVars {
            path: "/p1.txt",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key_r0 = FileCacheKey {
            instance: 10,
            generation: 2,
            site: 0,
            route: 0,
        };
        let key_r1 = FileCacheKey {
            instance: 10,
            generation: 2,
            site: 0,
            route: 1,
        };

        // Choose budget fitting exactly 2 entries under realistic inline + string + Arc + prebuilt head accounting.
        let one_entry_est = ENTRY_FIXED_OVERHEAD
            + 7
            + 68
            + 29
            + 150
            + 360
            + 64
            + super::cache::PrebuiltHeads::INNER_SIZE;
        let budget = one_entry_est * 2 + 128;
        let cache = current_cache();
        lock_cache(&cache).budget = budget;

        let make_req =
            |key: FileCacheKey, path: &'static [u8], encoded: &'static str| FileRequest {
                spec: &spec,
                path,
                encoded,
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(key),
            };

        let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &make_req(key_r0, b"/p1.txt", "/p1.txt"))
            .await
            .unwrap();
        let mut d = CaptureDownstream::new(b"GET /p2.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &make_req(key_r0, b"/p2.txt", "/p2.txt"))
            .await
            .unwrap();
        // Touch /p1.txt so /p2.txt becomes the LRU victim.
        let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &make_req(key_r0, b"/p1.txt", "/p1.txt"))
            .await
            .unwrap();
        // Insert /p3.txt -> must evict /p2.txt.
        let mut d = CaptureDownstream::new(b"GET /p3.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &make_req(key_r0, b"/p3.txt", "/p3.txt"))
            .await
            .unwrap();

        {
            let c = lock_cache(&cache);
            assert!(c.total_bytes <= budget, "total_bytes={}", c.total_bytes);
            assert_eq!(c.entries.len(), 2);
            let paths: Vec<&[u8]> = c.entries.keys().map(|k| k.path.as_ref()).collect();
            assert!(paths.contains(&&b"/p1.txt"[..]));
            assert!(!paths.contains(&&b"/p2.txt"[..]), "LRU victim evicted");
            assert!(paths.contains(&&b"/p3.txt"[..]));
            let expected_bytes: usize = c.entries.values().map(|e| e.bytes_used).sum();
            assert_eq!(c.total_bytes, expected_bytes);
            for e in c.entries.values() {
                assert!(e.bytes_used >= ENTRY_FIXED_OVERHEAD + 150);
            }
        }

        // Single entry > budget still serves 200 without violating budget or wiping smaller entries.
        let mut d = CaptureDownstream::new(b"GET /huge.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let out = serve(&mut d, &make_req(key_r0, b"/huge.txt", "/huge.txt"))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(d.inner.body.len(), 4096);
        {
            let c = lock_cache(&cache);
            assert!(c.total_bytes <= budget);
            assert_eq!(c.entries.len(), 2);
        }

        // Generation monotonicity: older generation (1 < 2) cannot wipe generation 2.
        let old_gen = FileCacheKey {
            instance: 10,
            generation: 1,
            site: 0,
            route: 0,
        };
        let mut d = CaptureDownstream::new(b"GET /p1.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &make_req(old_gen, b"/p1.txt", "/p1.txt"))
            .await
            .unwrap();
        invalidate_cache(&cache, old_gen, b"/p3.txt", u64::MAX, None);
        {
            let c = lock_cache(&cache);
            assert_eq!(c.instance, 10);
            assert_eq!(c.generation, 2);
            assert_eq!(c.entries.len(), 2);
        }

        // Instance isolation: distinct instance with same generation=2 cannot hit instance 10.
        let other_inst = FileCacheKey {
            instance: 11,
            generation: 2,
            site: 0,
            route: 0,
        };
        let cond = Conditions {
            method: b"GET",
            ..Conditions::default()
        };
        assert!(matches!(
            lookup_cache_at(
                &cache,
                &CacheQuery {
                    key: other_inst,
                    path: b"/p3.txt",
                    head_only: false,
                    can_stream: true,
                    conditions: &cond,
                    accept_encoding: None,
                    encode: None,
                    sidecar_cands: &[],
                },
                Instant::now(),
            ),
            CacheLookup::Miss { hint: None, .. }
        ));

        // Sparse capacity shrinking after mass insert + invalidation.
        let shrink_cache = Mutex::new(FileCache::new(16 * 1024 * 1024));
        let p_file = dir.path.join("p1.txt");
        let t0 = Instant::now();
        for i in 0..300usize {
            let p = format!("/mass-{i}");
            let loaded = sample_loaded(&p_file, &body_150, t0, (i + 1) as u64, (i + 2) as u64);
            update_cache(&shrink_cache, key_r1, p.as_bytes(), &loaded, &[], &[], None);
        }
        let peak_cap = lock_cache(&shrink_cache).entries.capacity();
        assert!(peak_cap >= 300, "peak_cap={peak_cap}");
        for i in 0..298usize {
            let p = format!("/mass-{i}");
            lock_cache(&shrink_cache).remove_entry(key_r1, p.as_bytes());
        }
        let shrunk_cap = lock_cache(&shrink_cache).entries.capacity();
        assert!(
            shrunk_cap < peak_cap && shrunk_cap <= 128,
            "entries capacity must shrink after mass eviction (peak={peak_cap}, shrunk={shrunk_cap})"
        );

        // `try_files` rewritten fallback paths are NOT cached.
        lock_cache(&cache).budget = 64 * 1024;
        let spa_spec = FilesSpec {
            root: dir.path.clone(),
            try_files: vec!["{path}".to_owned(), "/index.html".to_owned()],
            index: vec!["index.html".to_owned()],
        };
        let spa_key = FileCacheKey {
            instance: 12,
            generation: 1,
            site: 0,
            route: 0,
        };
        for (path, encoded) in [
            (&b"/missing-1"[..], "/missing-1"),
            (&b"/missing-2"[..], "/missing-2"),
            (&b"/missing-3"[..], "/missing-3"),
        ] {
            let req = FileRequest {
                spec: &spa_spec,
                path,
                encoded,
                query: None,
                rules: &[],
                vars: &vars,
                keep_alive: true,
                idle: Duration::from_secs(5),
                encode: None,
                cache_key: Some(spa_key),
            };
            let raw = format!("GET {encoded} HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let mut d = CaptureDownstream::new(raw.as_bytes());
            let out = serve(&mut d, &req).await.unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(d.inner.body, b"SPA_INDEX");
        }
        assert_eq!(
            lock_cache(&cache).entries.len(),
            0,
            "rewritten SPA fallbacks must not populate cache"
        );
        let direct_req = FileRequest {
            spec: &spa_spec,
            path: b"/index.html",
            encoded: "/index.html",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(spa_key),
        };
        let mut d = CaptureDownstream::new(b"GET /index.html HTTP/1.1\r\nHost: app.test\r\n\r\n");
        serve(&mut d, &direct_req).await.unwrap();
        assert_eq!(lock_cache(&cache).entries.len(), 1);
    });
}

#[test]
fn cold_head_and_304_skip_body_reads_and_non_active_ranges_serve_sidecars() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("cold-meta-and-range");
        let base = b"console.log('cold metadata and range edge cases');";
        let br = b"BR_SIDECAR_BYTES_DATA";
        dir.write("head.js", base);
        dir.write("head.js.br", br);
        dir.write("cond.js", base);
        dir.write("cond.js.br", br);
        dir.write("edge.js", base);
        dir.write("edge.js.br", br);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/head.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 20,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req_for = |path: &'static [u8], encoded: &'static str| FileRequest {
            spec: &spec,
            path,
            encoded,
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        let cache = current_cache();

        let mut d_head_id =
            CaptureDownstream::new(b"HEAD /head.js HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let out = serve(&mut d_head_id, &req_for(b"/head.js", "/head.js"))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.bytes_out, 0);
        assert_eq!(
            d_head_id.inner.starts,
            vec![(200, BodyLength::Known(base.len() as u64))]
        );

        let mut d_head_br = CaptureDownstream::new(
            b"HEAD /head.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\n\r\n",
        );
        let out = serve(&mut d_head_br, &req_for(b"/head.js", "/head.js"))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.bytes_out, 0);
        assert_eq!(d_head_br.header("content-encoding"), Some("br"));
        assert_eq!(
            d_head_br.inner.starts,
            vec![(200, BodyLength::Known(br.len() as u64))]
        );

        {
            let c = lock_cache(&cache);
            let entry = c
                .entries
                .iter()
                .find(|(k, _)| k.path.as_ref() == b"/head.js")
                .unwrap()
                .1;
            assert!(entry.identity.is_none());
            match &entry.sidecars[sidecar_slot(Coding::Br).unwrap()] {
                SidecarState::Present(sc) => assert!(sc.bytes.is_none()),
                _ => panic!("expected metadata-only Present sidecar"),
            }
        }

        let mut d_304_id = CaptureDownstream::new(
            b"GET /cond.js HTTP/1.1\r\nHost: app.test\r\nIf-Modified-Since: Fri, 31 Dec 2099 23:59:59 GMT\r\n\r\n",
        );
        assert_eq!(
            serve(&mut d_304_id, &req_for(b"/cond.js", "/cond.js"))
                .await
                .unwrap()
                .status,
            304
        );
        let mut d_304_br = CaptureDownstream::new(
            b"GET /cond.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nIf-Modified-Since: Fri, 31 Dec 2099 23:59:59 GMT\r\n\r\n",
        );
        assert_eq!(
            serve(&mut d_304_br, &req_for(b"/cond.js", "/cond.js"))
                .await
                .unwrap()
                .status,
            304
        );
        {
            let c = lock_cache(&cache);
            let entry = c
                .entries
                .iter()
                .find(|(k, _)| k.path.as_ref() == b"/cond.js")
                .unwrap()
                .1;
            assert!(entry.identity.is_none());
            match &entry.sidecars[sidecar_slot(Coding::Br).unwrap()] {
                SidecarState::Present(sc) => assert!(sc.bytes.is_none()),
                _ => panic!("expected metadata-only Present sidecar"),
            }
        }

        let cases: &[(&str, &[u8], bool)] = &[
            (
                "HEAD+Range",
                b"HEAD /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-4\r\n\r\n",
                true,
            ),
            (
                "malformed Range",
                b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=bad\r\n\r\n",
                false,
            ),
            (
                "multi-range",
                b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-1,4-5\r\n\r\n",
                false,
            ),
            (
                "failed If-Range",
                b"GET /edge.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: br\r\nRange: bytes=0-4\r\nIf-Range: \"stale\"\r\n\r\n",
                false,
            ),
        ];
        for pass in ["cold", "warm"] {
            for &(label, raw, is_head) in cases {
                if pass == "cold" {
                    lock_cache(&cache).remove_entry(key, b"/edge.js");
                }
                let mut d = CaptureDownstream::new(raw);
                let out = serve(&mut d, &req_for(b"/edge.js", "/edge.js"))
                    .await
                    .unwrap();
                assert_eq!(out.status, 200, "{pass} {label}");
                assert_eq!(d.header("content-encoding"), Some("br"), "{pass} {label}");
                if is_head {
                    assert!(d.inner.body.is_empty(), "{pass} {label}");
                    assert_eq!(
                        d.inner.starts,
                        vec![(200, BodyLength::Known(br.len() as u64))]
                    );
                } else {
                    assert_eq!(d.inner.body, br, "{pass} {label}");
                }
            }
        }
    });
}

#[test]
fn cached_body_over_chunk_splits_on_h1_for_per_chunk_idle_and_stays_shared_on_h2() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("h1-chunk-idle");
        // Verify helper boundary: <= 64 KiB single write, > 64 KiB in 32 KiB chunks.
        assert_eq!(h1_static_chunk_size(0), H1_SINGLE_WRITE_LIMIT);
        assert_eq!(
            h1_static_chunk_size(H1_SINGLE_WRITE_LIMIT),
            H1_SINGLE_WRITE_LIMIT
        );
        assert_eq!(
            h1_static_chunk_size(H1_SINGLE_WRITE_LIMIT + 1),
            H1_LARGE_CHUNK
        );

        let exact_64k = pattern_bytes(H1_SINGLE_WRITE_LIMIT);
        dir.write("exact64k.bin", &exact_64k);
        let over_64k = pattern_bytes(H1_SINGLE_WRITE_LIMIT + 1);
        dir.write("over64k.bin", &over_64k);
        // 350 KiB > H1_SINGLE_WRITE_LIMIT (64 KiB) and <= MAX_CACHED_FILE (512 KiB).
        let len = 350 * 1024;
        let payload = pattern_bytes(len);
        dir.write("medium.bin", &payload);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let key = FileCacheKey {
            instance: 50,
            generation: 1,
            site: 0,
            route: 0,
        };

        // Files <= 64 KiB go out in ONE single write on HTTP/1.1 (zero extra syscalls).
        let vars_64k = RequestVars {
            path: "/exact64k.bin",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let req_64k = FileRequest {
            spec: &spec,
            path: b"/exact64k.bin",
            encoded: "/exact64k.bin",
            query: None,
            rules: &[],
            vars: &vars_64k,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        for pass in ["cold", "warm"] {
            let mut d = CaptureDownstream::with_protocol(
                b"GET /exact64k.bin HTTP/1.1\r\nHost: app.test\r\n\r\n",
                Protocol::Http11,
            );
            let out = serve(&mut d, &req_64k).await.unwrap();
            assert_eq!(out.status, 200, "{pass}");
            assert_eq!(d.inner.body, exact_64k, "{pass}");
            assert_eq!(d.inner.shared_calls, 1, "{pass} <= 64 KiB single write");
            assert_eq!(d.inner.chunk_lens, vec![H1_SINGLE_WRITE_LIMIT], "{pass}");
        }

        // 64 KiB + 1 splits into 32 KiB chunks on HTTP/1.1.
        let vars_over = RequestVars {
            path: "/over64k.bin",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let req_over = FileRequest {
            spec: &spec,
            path: b"/over64k.bin",
            encoded: "/over64k.bin",
            query: None,
            rules: &[],
            vars: &vars_over,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        let mut d_over = CaptureDownstream::with_protocol(
            b"GET /over64k.bin HTTP/1.1\r\nHost: app.test\r\n\r\n",
            Protocol::Http11,
        );
        let out_over = serve(&mut d_over, &req_over).await.unwrap();
        assert_eq!(out_over.status, 200);
        assert_eq!(d_over.inner.body, over_64k);
        assert_eq!(d_over.inner.shared_calls, 0);
        assert_eq!(
            d_over.inner.chunk_lens,
            vec![H1_LARGE_CHUNK, H1_LARGE_CHUNK, 1]
        );

        let vars = RequestVars {
            path: "/medium.bin",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/medium.bin",
            encoded: "/medium.bin",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };

        // Cold miss + warm hit over HTTP/1.1 both chunk at H1_LARGE_CHUNK (32 KiB).
        let expected_h1_chunks: Vec<usize> =
            payload.chunks(H1_LARGE_CHUNK).map(<[u8]>::len).collect();
        for pass in ["cold", "warm"] {
            let mut d = CaptureDownstream::with_protocol(
                b"GET /medium.bin HTTP/1.1\r\nHost: app.test\r\n\r\n",
                Protocol::Http11,
            );
            let out = serve(&mut d, &req).await.unwrap();
            assert_eq!(out.status, 200, "{pass}");
            assert_eq!(out.bytes_out, len as u64, "{pass}");
            assert_eq!(d.inner.body, payload, "{pass}");
            assert_eq!(
                d.inner.chunk_lens, expected_h1_chunks,
                "{pass} HTTP/1.1 must emit 32 KiB H1_LARGE_CHUNK slices"
            );
        }

        // Same cached entry over HTTP/2 and HTTP/3 uses one zero-copy `data_shared` call.
        for proto in [Protocol::Http2, Protocol::Http3] {
            let mut d_mux = CaptureDownstream::with_protocol(
                b"GET /medium.bin HTTP/1.1\r\nHost: app.test\r\n\r\n",
                proto,
            );
            let out_mux = serve(&mut d_mux, &req).await.unwrap();
            assert_eq!(out_mux.status, 200, "{proto:?}");
            assert_eq!(d_mux.inner.body, payload, "{proto:?}");
            assert_eq!(d_mux.inner.shared_calls, 1, "{proto:?}");
            assert_eq!(d_mux.inner.chunk_lens, vec![len], "{proto:?}");
        }
    });
}

#[test]
fn head_and_get_agree_on_etag_and_conditionals_for_compress_sites() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("head-get-compress");
        let html = b"<p>caph head and get compress etag agreement</p>\n".repeat(40);
        dir.write("page.html", &html);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let enc = Encode {
            codings: vec![Coding::Gzip],
            minimum_length: 64,
        };
        let vars = RequestVars {
            path: "/page.html",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 51,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/page.html",
            encoded: "/page.html",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: Some(&enc),
            cache_key: Some(key),
        };

        // 1. Cold HEAD on compress site selects gzip ETag, emits Content-Encoding,
        // omits Content-Length (BodyLength::None), and does NOT read file body.
        let mut d_head = CaptureDownstream::new(
            b"HEAD /page.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        let out_head = serve(&mut d_head, &req).await.unwrap();
        assert_eq!(out_head.status, 200);
        assert_eq!(out_head.bytes_out, 0);
        assert!(d_head.inner.body.is_empty());
        assert_eq!(d_head.header("content-encoding"), Some("gzip"));
        assert_eq!(d_head.header("vary"), Some("Accept-Encoding"));
        assert_eq!(d_head.inner.starts, vec![(200, BodyLength::None)]);
        let head_etag = d_head.header("etag").unwrap().to_owned();
        assert!(head_etag.ends_with("-gzip\""), "{head_etag}");
        assert!(
            lock_cache(&current_cache())
                .entries
                .values()
                .next()
                .unwrap()
                .identity
                .is_none(),
            "cold HEAD on compress site must not read base body"
        );

        // 2. GET with If-Match from HEAD succeeds (200) with identical ETag.
        let get_im = format!(
            "GET /page.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\nIf-Match: {head_etag}\r\n\r\n"
        );
        let mut d_get = CaptureDownstream::new(get_im.as_bytes());
        let out_get = serve(&mut d_get, &req).await.unwrap();
        assert_eq!(out_get.status, 200);
        assert_eq!(d_get.header("content-encoding"), Some("gzip"));
        assert_eq!(d_get.header("etag"), Some(head_etag.as_str()));
        assert_eq!(&d_get.inner.body[..2], &[0x1f, 0x8b], "valid gzip body");

        // 3. HEAD with If-None-Match from GET returns 304 Not Modified (cache hit).
        let head_inm = format!(
            "HEAD /page.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\nIf-None-Match: {head_etag}\r\n\r\n"
        );
        let mut d_head_304 = CaptureDownstream::new(head_inm.as_bytes());
        let out_304 = serve(&mut d_head_304, &req).await.unwrap();
        assert_eq!(out_304.status, 304);
        assert_eq!(d_head_304.header("etag"), Some(head_etag.as_str()));
        assert!(d_head_304.inner.body.is_empty());

        // 4. Warm HEAD (cache hit) also omits Content-Length and matches GET ETag.
        let mut d_head2 = CaptureDownstream::new(
            b"HEAD /page.html HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        let out_head2 = serve(&mut d_head2, &req).await.unwrap();
        assert_eq!(out_head2.status, 200);
        assert_eq!(out_head2.bytes_out, 0);
        assert_eq!(d_head2.header("content-encoding"), Some("gzip"));
        assert_eq!(d_head2.header("etag"), Some(head_etag.as_str()));
        assert_eq!(d_head2.inner.starts, vec![(200, BodyLength::None)]);
    });
}

#[test]
fn file_deletion_returns_404_invalidates_entry_and_records_tombstone() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("delete-404");
        let file = dir.write("gone.txt", b"HERE_NOW");
        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let vars = RequestVars {
            path: "/gone.txt",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let key = FileCacheKey {
            instance: 52,
            generation: 1,
            site: 0,
            route: 0,
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/gone.txt",
            encoded: "/gone.txt",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: None,
            cache_key: Some(key),
        };
        let cache = current_cache();
        lock_cache(&cache).revalidate = Duration::ZERO;

        let mut d1 = CaptureDownstream::new(b"GET /gone.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let out1 = serve(&mut d1, &req).await.unwrap();
        assert_eq!(out1.status, 200);
        assert_eq!(d1.inner.body, b"HERE_NOW");
        assert_eq!(lock_cache(&cache).entries.len(), 1);

        std::fs::remove_file(&file).unwrap();
        let mut d2 = CaptureDownstream::new(b"GET /gone.txt HTTP/1.1\r\nHost: app.test\r\n\r\n");
        let out2 = serve(&mut d2, &req).await.unwrap();
        assert_eq!(out2.status, 404);
        let c = lock_cache(&cache);
        assert!(c.entries.is_empty(), "deleted file must be evicted");
        assert_eq!(c.tombstones.len(), 1, "deletion must record tombstone");
    });
}

#[test]
fn serve_request_and_files_serve_future_sizes_stay_bounded() {
    fn serve_request_size<D: Downstream>() -> usize {
        fn measure<'a, D: Downstream, F: std::future::Future>(
            _: fn(&'a crate::runtime::Shared, &'a crate::runtime::Runtime, &'a mut D) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }
        measure::<D, _>(crate::server::serve_request::<D>)
    }

    fn files_serve_size<D: Downstream>() -> usize {
        fn measure<'a, D: Downstream, F: std::future::Future>(
            _: fn(&'a mut D, &'a FileRequest<'a>) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }
        measure::<D, _>(serve::<D>)
    }

    let h1_req = serve_request_size::<crate::conn::Client<tokio::net::TcpStream>>();
    let mux_req = serve_request_size::<crate::mux::MuxStream>();
    let h1_files = files_serve_size::<crate::conn::Client<tokio::net::TcpStream>>();
    let mux_files = files_serve_size::<crate::mux::MuxStream>();
    assert!(
        h1_files <= 3072,
        "files::serve<H1> future bloated: {h1_files} B"
    );
    assert!(
        mux_files <= 3072,
        "files::serve<Mux> future bloated: {mux_files} B"
    );
    assert!(
        h1_req <= 4096,
        "serve_request<H1> future bloated: {h1_req} B"
    );
    assert!(
        mux_req <= 4096,
        "serve_request<Mux> future bloated: {mux_req} B"
    );
}

#[test]
fn lru_eviction_over_budget_removal_and_long_404_tombstones_preserve_order_with_fixed_memory() {
    let dir = TempDir::new("evict-tombstone");
    let v1_path = dir.write("v1.txt", b"OLD_V1");
    let v2_path = dir.write("v2.txt", b"NEW_V2_PAYLOAD");
    let filler_path = dir.write("filler.txt", b"FILLER_PAYLOAD");
    let t0 = Instant::now();
    let key = FileCacheKey {
        instance: 60,
        generation: 1,
        site: 0,
        route: 0,
    };

    // 1. V1 (start_seq=1) delayed -> V2 (start_seq=3) published -> LRU eviction
    // drops V2 -> delayed V1 arrives and MUST be rejected (never resurrects!).
    let v2_loaded = sample_loaded(&v2_path, b"NEW_V2_PAYLOAD", t0, 3, 4);
    let one_entry_budget = ENTRY_FIXED_OVERHEAD + 604 + super::cache::PrebuiltHeads::INNER_SIZE;
    let cache = Mutex::new(FileCache::new(one_entry_budget));
    update_cache(&cache, key, b"/target", &v2_loaded, &[], &[], None);
    assert_eq!(lock_cache(&cache).entries.len(), 1);

    // Insert another entry so LRU pressure evicts `/target` (V2, start_seq=3).
    let filler_loaded = sample_loaded(&filler_path, b"FILLER_PAYLOAD", t0, 5, 6);
    update_cache(&cache, key, b"/other", &filler_loaded, &[], &[], None);
    {
        let c = lock_cache(&cache);
        assert_eq!(c.entries.len(), 1);
        assert!(
            c.entries.keys().all(|k| k.path.as_ref() == b"/other"),
            "LRU must evict /target"
        );
    }

    // Delayed V1 (start_seq=1) arrives after V2 was evicted -> MUST be rejected!
    let v1_delayed = sample_loaded(&v1_path, b"OLD_V1", t0, 1, 2);
    update_cache(&cache, key, b"/target", &v1_delayed, &[], &[], None);
    {
        let c = lock_cache(&cache);
        assert!(
            c.entries.keys().all(|k| k.path.as_ref() != b"/target"),
            "delayed V1 must not resurrect after V2 LRU eviction"
        );
    }

    // Newer V3 (start_seq=7 > 3) on `/target` succeeds cleanly.
    let v3_loaded = sample_loaded(&v2_path, b"NEW_V3_PAYLOAD", t0, 7, 8);
    update_cache(&cache, key, b"/target", &v3_loaded, &[], &[], None);
    assert!(
        lock_cache(&cache)
            .entries
            .keys()
            .any(|k| k.path.as_ref() == b"/target"),
        "fresh V3 after eviction watermark must succeed"
    );

    // 2. Over-budget `remove_entry()` preserves watermark so older V1 is rejected.
    let tiny_cache = Mutex::new(FileCache::new(
        ENTRY_FIXED_OVERHEAD + 584 + super::cache::PrebuiltHeads::INNER_SIZE,
    ));
    let oversized_body = vec![b'X'; 512];
    let oversized_path = dir.write("oversized.txt", &oversized_body);
    let v2_over = sample_loaded(&oversized_path, &oversized_body, t0, 20, 21);
    update_cache(&tiny_cache, key, b"/big", &v2_over, &[], &[], None);
    assert!(
        lock_cache(&tiny_cache).entries.is_empty(),
        "over-budget entry must be removed"
    );
    // Delayed smaller V1 (start_seq=10 < 20) would fit budget but MUST be rejected!
    let v1_small = sample_loaded(&v1_path, b"V1", t0, 10, 11);
    update_cache(&tiny_cache, key, b"/big", &v1_small, &[], &[], None);
    assert!(
        lock_cache(&tiny_cache).entries.is_empty(),
        "delayed V1 must not publish after over-budget V2 watermark"
    );
    // Newer small V3 (start_seq=25 > 20) publishes cleanly.
    let v3_small = sample_loaded(&v1_path, b"V3", t0, 25, 26);
    update_cache(&tiny_cache, key, b"/big", &v3_small, &[], &[], None);
    assert_eq!(lock_cache(&tiny_cache).entries.len(), 1);

    // 3. Fixed-size hashed tombstones: 300 distinct 8 KiB 404 paths stay capped at
    // MAX_TOMBSTONES with zero heap path storage in `tombstones`.
    assert!(
        std::mem::size_of::<TombstoneKey>() <= 64,
        "TombstoneKey must stay fixed-size without heap path storage"
    );
    let flood_cache = Mutex::new(FileCache::new(worker_cache_budget()));
    for i in 0..300usize {
        let mut long_path = format!("/404-{i}-").into_bytes();
        long_path.resize(8192, b'a');
        invalidate_cache(&flood_cache, key, &long_path, 100 + i as u64, None);
    }
    let fc = lock_cache(&flood_cache);
    assert_eq!(fc.tombstones.len(), MAX_TOMBSTONES);
    assert_eq!(fc.tombstone_floor, 100 + (300 - MAX_TOMBSTONES - 1) as u64);
}

#[test]
fn buffered_dynamic_compression_512k_to_1m_retries_or_fails_closed_without_caching_raw_body() {
    block_on(async {
        let _reset = CacheResetGuard::new();
        let dir = TempDir::new("dyn-buf-600k");
        // 600 KiB: strictly above MAX_CACHED_FILE (512 KiB) and below BUFFER_COMPRESS_LIMIT (1 MiB).
        let v1_bytes = b"alpha-beta-gamma-v1-".repeat(30_720); // 614,400 B (600 KiB)
        let v2_bytes = b"delta-omega-sigma-v2".repeat(31_000); // 620,000 B (~605 KiB)
        let file_path = dir.write("bundle.js", &v1_bytes);

        let spec = FilesSpec {
            root: dir.path.clone(),
            try_files: Vec::new(),
            index: Vec::new(),
        };
        let enc = Encode {
            codings: vec![Coding::Gzip],
            minimum_length: 64,
        };
        let owned_cond = OwnedConditions {
            method: Box::from(&b"GET"[..]),
            if_match: None,
            if_none_match: None,
            if_modified_since: None,
            if_unmodified_since: None,
            range: None,
            if_range: None,
        };
        let key = FileCacheKey {
            instance: 61,
            generation: 1,
            site: 0,
            route: 0,
        };
        let cache = current_cache();

        // (a) Single concurrent mutation on attempt 0 -> retries on attempt 1 ->
        // verified OwnedBody::Memory, NOT cached as raw body (> 512 KiB), and
        // serves consistent compressed bytes + fresh ETag.
        let edit_path = file_path.clone();
        let v2_clone = v2_bytes.clone();
        let mut attempts = 0usize;
        let outcome = resolve_and_maybe_read_with_hook(
            &ResolveInput {
                spec: &spec,
                path: b"/bundle.js",
                sidecar_cands: &[],
                conditions: &owned_cond,
                accept_encoding: Some(b"gzip"),
                encode: Some(&enc),
                can_stream: true,
                hint: None,
            },
            |attempt| {
                attempts += 1;
                if attempt == 0 {
                    std::fs::write(&edit_path, &v2_clone).unwrap();
                }
            },
        );
        assert_eq!(attempts, 2, "600 KiB buffered dynamic read must retry once");
        let BlockingResult::File(loaded) = outcome.result.unwrap() else {
            panic!("expected File");
        };
        assert_eq!(loaded.base_id.len, v2_bytes.len() as u64);
        assert!(
            !loaded.base_cacheable,
            "600 KiB raw body (> MAX_CACHED_FILE) must NOT be marked cacheable"
        );
        match &loaded.base_body {
            OwnedBody::Memory(raw) => assert_eq!(raw.as_ref(), v2_bytes.as_slice()),
            _ => panic!("expected verified OwnedBody::Memory for buffered dynamic compression"),
        }
        let expected_etag = match &loaded.rep {
            SelectedRep::Dynamic { coding, etag, .. } => {
                assert_eq!(*coding, Coding::Gzip);
                etag.clone()
            }
            _ => panic!("expected SelectedRep::Dynamic"),
        };

        update_cache(&cache, key, b"/bundle.js", &loaded, &[], &[], None);
        {
            let c = lock_cache(&cache);
            assert_eq!(c.entries.len(), 1);
            let entry = c.entries.values().next().unwrap();
            assert!(
                entry.identity.is_none(),
                "600 KiB raw body must never be stored in FileCache"
            );
        }

        let vars = RequestVars {
            path: "/bundle.js",
            query: None,
            host: "app.test",
            scheme: "https",
            remote_host: "127.0.0.1",
        };
        let req = FileRequest {
            spec: &spec,
            path: b"/bundle.js",
            encoded: "/bundle.js",
            query: None,
            rules: &[],
            vars: &vars,
            keep_alive: true,
            idle: Duration::from_secs(5),
            encode: Some(&enc),
            cache_key: Some(key),
        };
        let mut d = CaptureDownstream::new(
            b"GET /bundle.js HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        let out = send_loaded(&mut d, &req, false, *loaded).await.unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(d.header("content-encoding"), Some("gzip"));
        assert_eq!(d.header("etag"), Some(expected_etag.as_str()));
        assert_eq!(
            d.inner.body,
            encode::compress(Coding::Gzip, &v2_bytes),
            "compressed output must match verified post-retry V2 bytes"
        );

        // (b) Persistent concurrent mutation on every attempt fails closed
        // without publishing obsolete metadata into cache.
        let edit_path2 = file_path.clone();
        let mut persistent = 0usize;
        let fail = resolve_and_maybe_read_with_hook(
            &ResolveInput {
                spec: &spec,
                path: b"/bundle.js",
                sidecar_cands: &[],
                conditions: &owned_cond,
                accept_encoding: Some(b"gzip"),
                encode: Some(&enc),
                can_stream: true,
                hint: None,
            },
            |attempt| {
                persistent += 1;
                let mut mutated = v2_bytes.clone();
                mutated.extend(std::iter::repeat_n(b'Z', attempt + 17));
                std::fs::write(&edit_path2, &mutated).unwrap();
            },
        );
        assert_eq!(persistent, 3);
        let err = fail
            .result
            .err()
            .expect("persistent 600 KiB mutation must fail closed");
        assert!(err.to_string().contains("file modified concurrently"));
        invalidate_cache(&cache, key, b"/bundle.js", fail.done_seq, None);
        assert!(
            lock_cache(&cache).entries.is_empty(),
            "persistent 600 KiB mutation must invalidate cache and never publish stale metadata"
        );
    });
}

#[test]
fn prebuilt_heads_match_slow_path_stay_stateless_and_account_exact_bytes() {
    use caph_config::{HeaderAction, HeaderOp, Pos, Template};
    use caph_http::{
        h1::ResponseHead,
        hpack::{Decoder, FieldList, STATIC, decode_int, decode_str},
    };

    fn assert_strictly_stateless(block: &[u8]) {
        let mut pos = 0usize;
        let mut scratch = Vec::new();
        while pos < block.len() {
            let b = block[pos];
            if b & 0x80 != 0 {
                let (idx, used) = decode_int(&block[pos..], 7).expect("indexed int");
                assert!(
                    (1..=STATIC.len() as u64).contains(&idx),
                    "indexed field {idx} outside static table"
                );
                pos += used;
            } else {
                assert_ne!(b & 0xc0, 0x40, "forbidden Incremental Indexing (0x40)");
                assert_ne!(b & 0xe0, 0x20, "unexpected table size update (0x20)");
                let (idx, used) = decode_int(&block[pos..], 4).expect("literal name int");
                assert!(idx <= STATIC.len() as u64);
                pos += used;
                if idx == 0 {
                    scratch.clear();
                    pos += decode_str(&block[pos..], 7, &mut scratch).expect("literal name");
                }
                scratch.clear();
                pos += decode_str(&block[pos..], 7, &mut scratch).expect("literal value");
            }
        }
        assert_eq!(pos, block.len());
    }

    let op = |action: HeaderAction, name: &str, value: &str| HeaderOp {
        action,
        name: name.to_owned(),
        value: Template::parse(value, &Pos::default()).unwrap(),
    };

    // Dynamic `{var}` templates and `Date` Set/Remove rules are ineligible.
    assert!(
        super::cache::build_prebuilt_heads(
            "\"e1\"",
            "Thu, 01 Jan 1970 00:00:00 GMT",
            "text/plain",
            None,
            10,
            &[op(HeaderAction::Set, "X-Host", "{host}")],
        )
        .is_none()
    );
    assert!(
        super::cache::build_prebuilt_heads(
            "\"e1\"",
            "Thu, 01 Jan 1970 00:00:00 GMT",
            "text/plain",
            None,
            10,
            &[op(HeaderAction::Remove, "Date", "")],
        )
        .is_none()
    );
    assert!(
        super::cache::build_prebuilt_heads(
            "\"e1\"",
            "Thu, 01 Jan 1970 00:00:00 GMT",
            "text/plain",
            None,
            10,
            &[op(
                HeaderAction::Set,
                "date",
                "Thu, 01 Jan 1970 00:00:00 GMT"
            )],
        )
        .is_none()
    );

    // Complex static rule set: default HSTS, custom Cache-Control with OWS,
    // Set override, Remove, ?Date (must be suppressed), +Date (must be emitted).
    let rules = vec![
        op(
            HeaderAction::Default,
            "Strict-Transport-Security",
            "max-age=31536000",
        ),
        op(HeaderAction::Set, "Cache-Control", " public, max-age=3600 "),
        op(HeaderAction::Default, "Date", "should-not-appear"),
        op(HeaderAction::Add, "X-Extra", "v1"),
        op(HeaderAction::Add, "X-Extra", "v2"),
        op(HeaderAction::Remove, "Last-Modified", ""),
    ];

    for (coding, len) in [
        (None, 1234u64),
        (Some(Coding::Br), 567u64),
        (Some(Coding::Gzip), 678u64),
        (Some(Coding::Zstd), 456u64),
    ] {
        let heads = super::cache::build_prebuilt_heads(
            "\"0123456789abcdef\"",
            "Thu, 01 Jan 1970 00:00:00 GMT",
            "text/javascript; charset=utf-8",
            coding,
            len,
            &rules,
        )
        .expect("static rules must build prebuilt heads");

        // Verify H1 head parses cleanly when combined with date + CRLF.
        let mut h1_wire = Vec::new();
        h1_wire.extend_from_slice(heads.h1());
        let date_line = caph_codec::time::http_date_header_line();
        h1_wire.extend_from_slice(&date_line);
        h1_wire.extend_from_slice(b"\r\n");
        let mut resp = ResponseHead::new();
        assert_eq!(
            resp.parse(&h1_wire, &Limits::default()).unwrap(),
            Some(h1_wire.len())
        );
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.header(b"etag"), Some(&b"\"0123456789abcdef\""[..]));
        assert_eq!(resp.header(b"last-modified"), None, "removed by rule");
        assert_eq!(
            resp.header(b"content-type"),
            Some(&b"text/javascript; charset=utf-8"[..])
        );
        assert_eq!(resp.header(b"vary"), Some(&b"Accept-Encoding"[..]));
        assert_eq!(
            resp.header(b"strict-transport-security"),
            Some(&b"max-age=31536000"[..])
        );
        assert_eq!(
            resp.header(b"cache-control"),
            Some(&b"public, max-age=3600"[..])
        );
        assert_eq!(resp.content_length(), Some(len));
        assert_eq!(
            resp.headers()
                .filter(|(n, _)| n.eq_ignore_ascii_case(b"date"))
                .count(),
            1,
            "?Date default must be suppressed"
        );
        let extras: Vec<&[u8]> = resp
            .headers()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"x-extra"))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(extras, vec![&b"v1"[..], &b"v2"[..]]);
        if let Some(c) = coding {
            assert_eq!(resp.header(b"content-encoding"), Some(c.token().as_bytes()));
            assert_eq!(resp.header(b"accept-ranges"), None);
        } else {
            assert_eq!(resp.header(b"content-encoding"), None);
            assert_eq!(resp.header(b"accept-ranges"), Some(&b"bytes"[..]));
        }

        // Verify H2 head is strictly stateless and decodes with trimmed OWS.
        assert_strictly_stateless(heads.h2());
        let (date_hpack, date_hpack_len) = caph_http::hpack::http_date_hpack_field();
        let mut h2_wire = Vec::new();
        h2_wire.extend_from_slice(heads.h2());
        h2_wire.extend_from_slice(&date_hpack[..date_hpack_len]);
        let mut dec = Decoder::new(4096);
        let mut list = FieldList::default();
        dec.decode(&h2_wire, 64 * 1024, &mut list).unwrap();
        assert!(
            dec.table().is_empty(),
            "stateless block must not mutate HPACK table"
        );
        let pairs: Vec<(&[u8], &[u8])> = list.iter().collect();
        assert_eq!(pairs[0], (&b":status"[..], &b"200"[..]));
        assert!(pairs.contains(&(&b"cache-control"[..], &b"public, max-age=3600"[..])));
        assert!(pairs.contains(&(&b"strict-transport-security"[..], &b"max-age=31536000"[..])));
        let len_s = len.to_string();
        assert!(pairs.contains(&(&b"content-length"[..], len_s.as_bytes())));
        assert!(!pairs.iter().any(|(n, _)| *n == b"last-modified"));
        assert_eq!(pairs.iter().filter(|(n, _)| *n == b"date").count(), 1);

        // Verify H3 head is strictly stateless QPACK and decodes identically
        // to H2 (plus exact RFC 9114 section 4.2.2 uncompressed field-section size).
        let (date_qpack, date_qpack_len) = caph_http::qpack::http_date_qpack_field();
        let mut h3_wire = Vec::new();
        h3_wire.extend_from_slice(&caph_http::qpack::STATELESS_PREFIX);
        h3_wire.extend_from_slice(heads.h3());
        h3_wire.extend_from_slice(&date_qpack[..date_qpack_len]);
        let mut qlist = FieldList::default();
        caph_http::qpack::decode(&h3_wire, 64 * 1024, &mut qlist).unwrap();
        let qpairs: Vec<(&[u8], &[u8])> = qlist.iter().collect();
        assert_eq!(qpairs.len(), pairs.len());
        for (hp, qp) in pairs.iter().zip(qpairs.iter()) {
            assert_eq!(hp.0, qp.0, "H2 and H3 field names must match");
            if hp.0 != b"date" {
                assert_eq!(hp.1, qp.1, "H2 and H3 field values must match");
            }
        }
        let expected_h3_size: usize = qpairs
            .iter()
            .filter(|(n, _)| *n != b"date")
            .map(|(n, v)| n.len() + v.len() + 32)
            .sum();
        assert_eq!(heads.h3_field_section_size(), expected_h3_size);

        // Verify precomputed conservative HPACK header-block upper bound >= actual dynamic block.
        let mut dyn_enc = caph_http::hpack::Encoder::new();
        let mut dyn_out = Vec::new();
        for include_cl in [true, false] {
            for alt_svc in [None, Some(&b"h3=\":443\"; ma=86400"[..])] {
                dyn_out.clear();
                dyn_enc.encode_response_tracked(
                    200,
                    heads.h2_fields(include_cl, alt_svc).unwrap(),
                    Some(1_760_000_000),
                    true,
                    &mut dyn_out,
                );
                assert!(
                    heads.h2_dyn_header_upper_bound(include_cl, alt_svc) >= dyn_out.len(),
                    "precomputed H2 dynamic bound must dominate encoded block length"
                );
            }
        }
    }

    // Verify exact `bytes_used` / `total_bytes` accounting across identity + sidecar
    // updates, base replacement, and removal.
    let dir = TempDir::new("prebuilt-accounting");
    let p1 = dir.write("app.js", b"console.log(1);");
    let br1 = dir.write("app.js.br", b"BR_V1_DATA");
    let key = FileCacheKey {
        instance: 70,
        generation: 1,
        site: 0,
        route: 0,
    };
    let t0 = Instant::now();
    let cache = Mutex::new(FileCache::new(worker_cache_budget()));

    // Populate sidecar first (identity_heads must stay None, zero wasted bytes).
    let br_meta = std::fs::metadata(&br1).unwrap();
    let br_id = FileIdentity::from_metadata(&br_meta).unwrap();
    let base_meta = std::fs::metadata(&p1).unwrap();
    let base_id = FileIdentity::from_metadata(&base_meta).unwrap();
    let sc_validators = caph_files::Validators::for_sidecar_identity(&base_id, &br_id, "br");
    let sc_loaded = LoadedFile {
        checked_at: t0,
        start_seq: 1,
        done_seq: 2,
        rewritten: false,
        base_id,
        base_path: p1.clone(),
        content_type: caph_files::mime::content_type(&p1),
        base_body: OwnedBody::Empty,
        base_cacheable: false,
        rep: SelectedRep::Sidecar {
            coding: Coding::Br,
            id: br_id,
            validators: sc_validators.clone(),
            etag: sc_validators.etag(),
            last_modified: sc_validators.last_modified(),
            body: OwnedBody::Memory(Arc::from(&b"BR_V1_DATA"[..])),
            cacheable: true,
        },
        outcome: FileOutcome::Full,
        missing_sidecars: 0,
    };
    update_cache(
        &cache,
        key,
        b"/app.js",
        &sc_loaded,
        &[Coding::Br],
        &rules,
        None,
    );
    {
        let c = lock_cache(&cache);
        let e = c.entries.values().next().unwrap();
        assert!(e.identity_heads.is_none());
        let expected: usize = c.entries.values().map(|x| x.bytes_used).sum();
        assert_eq!(c.total_bytes, expected);
    }

    // Now populate identity variant too.
    let id_loaded = sample_loaded(&p1, b"console.log(1);", t0, 3, 4);
    update_cache(&cache, key, b"/app.js", &id_loaded, &[], &rules, None);
    let old_etag = {
        let c = lock_cache(&cache);
        let e = c.entries.values().next().unwrap();
        assert!(e.identity_heads.is_some());
        let heads = e.identity_heads.as_ref().unwrap();
        assert_eq!(
            heads.heap_bytes(),
            super::cache::PrebuiltHeads::INNER_SIZE
                + heads.h1().len()
                + heads.h2().len()
                + heads.h3().len()
                + super::cache::ARC_ALLOC_OVERHEAD
        );
        let expected: usize = c.entries.values().map(|x| x.bytes_used).sum();
        assert_eq!(c.total_bytes, expected);
        e.etag.clone()
    };

    // Replace base file on disk -> identity_heads rebuilds with new ETag and exact accounting.
    let p2 = dir.write("app_v2.js", b"console.log('version two longer');");
    let v2_loaded = sample_loaded(&p2, b"console.log('version two longer');", t0, 5, 6);
    update_cache(&cache, key, b"/app.js", &v2_loaded, &[], &rules, None);
    {
        let c = lock_cache(&cache);
        let e = c.entries.values().next().unwrap();
        assert_ne!(e.etag, old_etag);
        let heads = e.identity_heads.as_ref().unwrap();
        assert!(
            std::str::from_utf8(heads.h1())
                .unwrap()
                .contains(e.etag.as_ref()),
            "rebuilt H1 head must carry updated ETag"
        );
        let expected: usize = c.entries.values().map(|x| x.bytes_used).sum();
        assert_eq!(c.total_bytes, expected);
    }

    lock_cache(&cache).remove_entry(key, b"/app.js");
    assert_eq!(lock_cache(&cache).total_bytes, 0);
}

#[test]
fn try_fast_static_hit_enforces_staleness_sidecars_dynamic_encode_head_and_reload() {
    let dir = TempDir::new("fast-lookup");
    let app_path = dir.write(
        "app.js",
        b"console.log('hello world');".repeat(30).as_slice(),
    );
    let br_path = dir.write("app.js.br", b"BROTLI_SIDECAR");
    let empty_path = dir.write("empty.txt", b"");
    let big_path = dir.write("big.bin", &vec![b'B'; 600 * 1024]);
    let png_path = dir.write("img.png", &[0x89, b'P', b'N', b'G', 1, 2, 3, 4]);

    let key = FileCacheKey {
        instance: 71,
        generation: 1,
        site: 0,
        route: 0,
    };
    let t0 = Instant::now();
    let cache = Arc::new(Mutex::new(FileCache::new(worker_cache_budget())));

    // Seed /app.js with identity + .br sidecar + .zst missing + .gz unknown.
    let app_bytes = std::fs::read(&app_path).unwrap();
    let id_loaded = sample_loaded(&app_path, &app_bytes, t0, 1, 2);
    update_cache(&cache, key, b"/app.js", &id_loaded, &[], &[], None);

    let base_id = FileIdentity::from_metadata(&std::fs::metadata(&app_path).unwrap()).unwrap();
    let br_id = FileIdentity::from_metadata(&std::fs::metadata(&br_path).unwrap()).unwrap();
    let sc_val = caph_files::Validators::for_sidecar_identity(&base_id, &br_id, "br");
    let sc_loaded = LoadedFile {
        checked_at: t0,
        start_seq: 3,
        done_seq: 4,
        rewritten: false,
        base_id,
        base_path: app_path.clone(),
        content_type: caph_files::mime::content_type(&app_path),
        base_body: OwnedBody::Empty,
        base_cacheable: false,
        rep: SelectedRep::Sidecar {
            coding: Coding::Br,
            id: br_id,
            validators: sc_val.clone(),
            etag: sc_val.etag(),
            last_modified: sc_val.last_modified(),
            body: OwnedBody::Memory(Arc::from(&b"BROTLI_SIDECAR"[..])),
            cacheable: true,
        },
        outcome: FileOutcome::Full,
        missing_sidecars: 1, // marks zstd missing when probe_sidecars = [Zstd, Br]
    };
    update_cache(
        &cache,
        key,
        b"/app.js",
        &sc_loaded,
        &[Coding::Zstd, Coding::Br],
        &[],
        None,
    );

    let enc = Encode {
        codings: vec![Coding::Gzip, Coding::Br],
        minimum_length: 64,
    };

    // 1. Fresh sidecar hit (zstd missing -> falls through to br present).
    let q_br = super::FastStaticQuery {
        key,
        path: b"/app.js",
        head_only: false,
        can_stream: true,
        accept_encoding: Some(b"zstd, br"),
        encode: Some(&enc),
        rules: &[],
    };
    let hit = super::cache::lookup_fast_at(
        &cache,
        &q_br,
        &[Coding::Zstd, Coding::Br],
        t0 + Duration::from_millis(200),
    )
    .expect("fresh br sidecar hit");
    assert_eq!(hit.body.as_deref(), Some(&b"BROTLI_SIDECAR"[..]));
    assert_eq!(hit.body_len, 14);

    // 2. Unknown sidecar (.gz) must miss so slow path probes disk.
    let q_gz = super::FastStaticQuery {
        accept_encoding: Some(b"gzip"),
        ..q_br
    };
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_gz,
            &[Coding::Gzip],
            t0 + Duration::from_millis(200),
        )
        .is_none(),
        "Unknown sidecar must miss"
    );

    // 3. Dynamic compression candidate (sidecar missing, compress enabled) must miss on BOTH GET and HEAD!
    let mut all_missing = sample_loaded(&app_path, &app_bytes, t0, 5, 6);
    all_missing.missing_sidecars = 3;
    update_cache(
        &cache,
        key,
        b"/dyn.js",
        &all_missing,
        &[Coding::Zstd, Coding::Br, Coding::Gzip],
        &[],
        None,
    );
    let q_dyn_get = super::FastStaticQuery {
        key,
        path: b"/dyn.js",
        head_only: false,
        can_stream: true,
        accept_encoding: Some(b"gzip"),
        encode: Some(&enc),
        rules: &[],
    };
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_dyn_get,
            &[Coding::Gzip],
            t0 + Duration::from_millis(100),
        )
        .is_none(),
        "GET dynamic compress candidate must miss"
    );
    let q_dyn_head = super::FastStaticQuery {
        head_only: true,
        ..q_dyn_get
    };
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_dyn_head,
            &[Coding::Gzip],
            t0 + Duration::from_millis(100),
        )
        .is_none(),
        "HEAD dynamic compress candidate must miss (omits Content-Length + dynamic ETag)"
    );
    // Plain request without Accept-Encoding hits identity even with compress enabled!
    let q_dyn_plain = super::FastStaticQuery {
        accept_encoding: None,
        ..q_dyn_get
    };
    let plain_hit =
        super::cache::lookup_fast_at(&cache, &q_dyn_plain, &[], t0 + Duration::from_millis(100))
            .expect("identity hit when client sends no Accept-Encoding");
    assert_eq!(plain_hit.body.as_deref(), Some(app_bytes.as_slice()));

    // Non-compressible .png still hits fast path even with compress enabled and Accept-Encoding: gzip!
    let png_bytes = std::fs::read(&png_path).unwrap();
    let mut png_loaded = sample_loaded(&png_path, &png_bytes, t0, 7, 8);
    png_loaded.missing_sidecars = 1;
    update_cache(
        &cache,
        key,
        b"/img.png",
        &png_loaded,
        &[Coding::Gzip],
        &[],
        None,
    );
    let q_png = super::FastStaticQuery {
        key,
        path: b"/img.png",
        head_only: false,
        can_stream: true,
        accept_encoding: Some(b"gzip"),
        encode: Some(&enc),
        rules: &[],
    };
    let png_hit = super::cache::lookup_fast_at(
        &cache,
        &q_png,
        &[Coding::Gzip],
        t0 + Duration::from_millis(100),
    )
    .expect("non-compressible png must hit fast path");
    assert_eq!(png_hit.body.as_deref(), Some(png_bytes.as_slice()));

    // 4. Empty 0-byte file hits cleanly with body = None, body_len = 0.
    let empty_loaded = sample_loaded(&empty_path, b"", t0, 9, 10);
    update_cache(&cache, key, b"/empty.txt", &empty_loaded, &[], &[], None);
    let q_empty = super::FastStaticQuery {
        key,
        path: b"/empty.txt",
        head_only: false,
        can_stream: true,
        accept_encoding: None,
        encode: None,
        rules: &[],
    };
    let empty_hit = super::cache::lookup_fast_at(&cache, &q_empty, &[], t0).unwrap();
    assert!(empty_hit.body.is_none());
    assert_eq!(empty_hit.body_len, 0);

    // 5. Large > 512 KiB metadata-only file: HEAD hits, GET misses!
    let big_id = FileIdentity::from_metadata(&std::fs::metadata(&big_path).unwrap()).unwrap();
    let big_val = caph_files::Validators::from_identity(&big_id);
    let big_loaded = LoadedFile {
        checked_at: t0,
        start_seq: 11,
        done_seq: 12,
        rewritten: false,
        base_id: big_id,
        base_path: big_path.clone(),
        content_type: caph_files::mime::content_type(&big_path),
        base_body: OwnedBody::Empty,
        base_cacheable: false,
        rep: SelectedRep::Identity {
            etag: big_val.etag(),
            last_modified: big_val.last_modified(),
        },
        outcome: FileOutcome::Full,
        missing_sidecars: 0,
    };
    update_cache(&cache, key, b"/big.bin", &big_loaded, &[], &[], None);
    let q_big_get = super::FastStaticQuery {
        key,
        path: b"/big.bin",
        head_only: false,
        can_stream: true,
        accept_encoding: None,
        encode: None,
        rules: &[],
    };
    assert!(
        super::cache::lookup_fast_at(&cache, &q_big_get, &[], t0).is_none(),
        "GET on uncached >512 KiB file must miss"
    );
    let q_big_head = super::FastStaticQuery {
        head_only: true,
        ..q_big_get
    };
    let big_head_hit = super::cache::lookup_fast_at(&cache, &q_big_head, &[], t0)
        .expect("HEAD on metadata-cached >512 KiB file hits");
    assert!(big_head_hit.body.is_none());
    assert_eq!(big_head_hit.body_len, 600 * 1024);

    // 6. Staleness gates: >= 1s without lease misses; 1.1s WITH active lease hits; >= 2s ALWAYS misses!
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_br,
            &[Coding::Zstd, Coding::Br],
            t0 + REVALIDATE_INTERVAL,
        )
        .is_none(),
        "stale >= 1s without lease must miss"
    );
    // Simulate active revalidation lease acquired at t0 + 1.05s.
    {
        let mut c = lock_cache(&cache);
        let entry = c
            .entries
            .iter_mut()
            .find(|(k, _)| k.path.as_ref() == b"/app.js")
            .unwrap()
            .1;
        entry.inflight = Some((99, t0 + Duration::from_millis(1300)));
    }
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_br,
            &[Coding::Zstd, Coding::Br],
            t0 + Duration::from_millis(1150),
        )
        .is_some(),
        "bounded stale hit under active revalidation lease must succeed"
    );
    // Extend lease past MAX_STALE_AGE (2s) -> hard cap MUST still miss!
    {
        let mut c = lock_cache(&cache);
        let entry = c
            .entries
            .iter_mut()
            .find(|(k, _)| k.path.as_ref() == b"/app.js")
            .unwrap()
            .1;
        entry.inflight = Some((99, t0 + Duration::from_secs(5)));
    }
    assert!(
        super::cache::lookup_fast_at(
            &cache,
            &q_br,
            &[Coding::Zstd, Coding::Br],
            t0 + super::MAX_STALE_AGE,
        )
        .is_none(),
        "hard MAX_STALE_AGE cap must miss even with active lease"
    );

    // 7. Reload generation bump clears cache and returns None.
    let next_gen = FileCacheKey {
        generation: 2,
        ..key
    };
    let q_next = super::FastStaticQuery {
        key: next_gen,
        ..q_empty
    };
    assert!(super::cache::lookup_fast_at(&cache, &q_next, &[], t0).is_none());
    assert!(lock_cache(&cache).entries.is_empty());
}

#[test]
fn front_cache_hit_path_reload_leases_head_get_invalidation_and_accept_encoding_memo() {
    use caph_config::{HeaderAction, HeaderOp, Pos, Template};
    use caph_files::front::CacheEpoch;

    let dir = TempDir::new("front-cache");
    let app_bytes = b"console.log('front-cache-v1');".repeat(16);
    let app_path = dir.write("app.js", &app_bytes);
    let zst_path = dir.write("app.js.zst", b"ZSTD_PACKED_V1");
    let br_path = dir.write("app.js.br", b"BROTLI_PACKED_V1");
    let gz_path = dir.write("app.js.gz", b"GZIP_PACKED_V1");
    let big_path = dir.write("big.bin", &vec![b'M'; 600 * 1024]);
    let dyn_path = dir.write("dyn.js", &app_bytes);

    let key = FileCacheKey {
        instance: 9101,
        generation: 1,
        site: 0,
        route: 0,
    };
    let t0 = Instant::now();
    let cache = current_cache();
    super::cache::front_cache_clear();

    // Populate authoritative thread-local FILE_CACHE with /app.js (identity + zst/br/gz).
    let id_loaded = sample_loaded(&app_path, &app_bytes, t0, 1, 2);
    update_cache(&cache, key, b"/app.js", &id_loaded, &[], &[], None);

    let base_id = FileIdentity::from_metadata(&std::fs::metadata(&app_path).unwrap()).unwrap();
    for (seq, (coding, sc_path, payload, ext)) in [
        (Coding::Zstd, &zst_path, &b"ZSTD_PACKED_V1"[..], "zst"),
        (Coding::Br, &br_path, &b"BROTLI_PACKED_V1"[..], "br"),
        (Coding::Gzip, &gz_path, &b"GZIP_PACKED_V1"[..], "gz"),
    ]
    .into_iter()
    .enumerate()
    {
        let sc_id = FileIdentity::from_metadata(&std::fs::metadata(sc_path).unwrap()).unwrap();
        let sc_val = caph_files::Validators::for_sidecar_identity(&base_id, &sc_id, ext);
        let s = 10 + (seq as u64) * 2;
        let sc_loaded = LoadedFile {
            checked_at: t0,
            start_seq: s,
            done_seq: s + 1,
            rewritten: false,
            base_id,
            base_path: app_path.clone(),
            content_type: caph_files::mime::content_type(&app_path),
            base_body: OwnedBody::Empty,
            base_cacheable: false,
            rep: SelectedRep::Sidecar {
                coding,
                id: sc_id,
                validators: sc_val.clone(),
                etag: sc_val.etag(),
                last_modified: sc_val.last_modified(),
                body: OwnedBody::Memory(Arc::from(payload)),
                cacheable: true,
            },
            outcome: FileOutcome::Full,
            missing_sidecars: 0,
        };
        update_cache(&cache, key, b"/app.js", &sc_loaded, &[coding], &[], None);
    }

    // Populate metadata-only >512 KiB file /big.bin.
    let big_id = FileIdentity::from_metadata(&std::fs::metadata(&big_path).unwrap()).unwrap();
    let big_val = caph_files::Validators::from_identity(&big_id);
    let big_loaded = LoadedFile {
        checked_at: t0,
        start_seq: 30,
        done_seq: 31,
        rewritten: false,
        base_id: big_id,
        base_path: big_path.clone(),
        content_type: caph_files::mime::content_type(&big_path),
        base_body: OwnedBody::Empty,
        base_cacheable: false,
        rep: SelectedRep::Identity {
            etag: big_val.etag(),
            last_modified: big_val.last_modified(),
        },
        outcome: FileOutcome::Full,
        missing_sidecars: 0,
    };
    update_cache(&cache, key, b"/big.bin", &big_loaded, &[], &[], None);

    // Populate /dyn.js with all sidecars missing for deflate dynamic encode check.
    let mut dyn_loaded = sample_loaded(&dyn_path, &app_bytes, t0, 32, 33);
    dyn_loaded.missing_sidecars = 3;
    update_cache(
        &cache,
        key,
        b"/dyn.js",
        &dyn_loaded,
        &[Coding::Zstd, Coding::Br, Coding::Gzip],
        &[],
        None,
    );

    let make_q =
        |path: &'static [u8], ae: Option<&'static [u8]>, head_only: bool| super::FastStaticQuery {
            key,
            path,
            head_only,
            can_stream: true,
            accept_encoding: ae,
            encode: None,
            rules: &[],
        };

    // 1. Accept-Encoding memo precedence (zstd > br > gzip, q-values, q=0 refusal, identity).
    let cases: &[(Option<&'static [u8]>, &[u8])] = &[
        (Some(b"gzip, deflate, br, zstd"), b"ZSTD_PACKED_V1"),
        (Some(b"gzip, br"), b"BROTLI_PACKED_V1"),
        (Some(b"gzip"), b"GZIP_PACKED_V1"),
        (Some(b"zstd;q=0.4, br;q=0.8, gzip;q=0.9"), b"GZIP_PACKED_V1"),
        (Some(b"zstd;q=0, br;q=0.7, gzip;q=0.5"), b"BROTLI_PACKED_V1"),
        (None, app_bytes.as_slice()),
    ];
    for &(ae, expected) in cases {
        let q = make_q(b"/app.js", ae, false);
        let warm = super::try_fast_static_hit(&q, t0 + Duration::from_millis(50))
            .expect("backing FILE_CACHE hit warms front cache");
        assert_eq!(warm.body.as_deref(), Some(expected));
    }
    // `"gzip, br"` and `"zstd;q=0, br;q=0.7, gzip;q=0.5"` both normalize to
    // the exact same canonical `CodingKey([Br, Gzip])` and share 1 slot, so
    // the 6 cases occupy exactly 5 canonical front-cache slots.
    assert_eq!(super::cache::front_cache_len(), 5);
    assert_eq!(
        super::cache::front_cache_epoch(),
        CacheEpoch::new(key.instance, key.generation)
    );

    // 2. Lock-free front-cache hits MUST NOT lock or touch FILE_CACHE (clock stays flat!).
    let clock_after_warm = lock_cache(&cache).clock;
    for &(ae, expected) in cases {
        let q = make_q(b"/app.js", ae, false);
        let hit = super::try_fast_static_hit(&q, t0 + Duration::from_millis(999))
            .expect("fresh front-cache hit at 999ms");
        assert_eq!(hit.body.as_deref(), Some(expected));
        assert!(!hit.h1_head().is_empty());
        assert!(!hit.h2_head().is_empty());
        assert!(!hit.h3_head().is_empty());
        assert!(hit.h3_field_section_size() > 0);

        // HEAD reuses the same warm front-cache slot with body = None.
        let q_head = make_q(b"/app.js", ae, true);
        let head_hit = super::try_fast_static_hit(&q_head, t0 + Duration::from_millis(999))
            .expect("HEAD reuses warm front-cache slot");
        assert!(head_hit.body.is_none());
        assert_eq!(head_hit.body_len, expected.len() as u64);
    }
    assert_eq!(
        lock_cache(&cache).clock,
        clock_after_warm,
        "hot front-cache hits must never acquire FILE_CACHE or advance its clock"
    );

    // 3. Metadata-only >512 KiB file: HEAD hits front cache, GET must miss!
    let q_big_head = make_q(b"/big.bin", None, true);
    let big_h1 = super::try_fast_static_hit(&q_big_head, t0 + Duration::from_millis(100))
        .expect("HEAD /big.bin warms front cache");
    assert!(big_h1.body.is_none());
    assert_eq!(big_h1.body_len, 600 * 1024);
    let clock_big = lock_cache(&cache).clock;
    let big_h2 = super::try_fast_static_hit(&q_big_head, t0 + Duration::from_millis(200))
        .expect("second HEAD /big.bin hits front cache");
    assert_eq!(big_h2.body_len, 600 * 1024);
    assert_eq!(lock_cache(&cache).clock, clock_big);
    assert!(
        super::try_fast_static_hit(
            &make_q(b"/big.bin", None, false),
            t0 + Duration::from_millis(200)
        )
        .is_none(),
        "GET /big.bin must miss metadata-only front-cache entry"
    );

    // 4. Dynamic `deflate` encode must not collide with identity front-cache entry.
    let deflate_enc = Encode {
        codings: vec![Coding::Deflate],
        minimum_length: 64,
    };
    let q_dyn_id = super::FastStaticQuery {
        key,
        path: b"/dyn.js",
        head_only: false,
        can_stream: true,
        accept_encoding: None,
        encode: Some(&deflate_enc),
        rules: &[],
    };
    let dyn_id_hit = super::try_fast_static_hit(&q_dyn_id, t0 + Duration::from_millis(100))
        .expect("identity hit under deflate encode");
    assert_eq!(dyn_id_hit.body.as_deref(), Some(app_bytes.as_slice()));
    let q_dyn_deflate = super::FastStaticQuery {
        accept_encoding: Some(b"deflate"),
        ..q_dyn_id
    };
    assert!(
        super::try_fast_static_hit(&q_dyn_deflate, t0 + Duration::from_millis(100)).is_none(),
        "Accept-Encoding: deflate must bail to dynamic compression instead of hitting identity front cache"
    );

    // 5. Non-static header rules (dynamic `{path}` template) bypass front cache.
    let dynamic_rules = [HeaderOp {
        action: HeaderAction::Set,
        name: "X-Path".to_owned(),
        value: Template::parse("{path}", &Pos::default()).unwrap(),
    }];
    let q_dyn_rule = super::FastStaticQuery {
        rules: &dynamic_rules,
        ..make_q(b"/app.js", Some(b"gzip, br"), false)
    };
    assert!(
        super::try_fast_static_hit(&q_dyn_rule, t0 + Duration::from_millis(100)).is_none(),
        "dynamic header rules must never serve from front cache"
    );

    // 6. 1s revalidation / 250ms inflight lease / 2s hard max-stale cap.
    let q_zst = make_q(b"/app.js", Some(b"gzip, deflate, br, zstd"), false);
    assert!(
        super::try_fast_static_hit(&q_zst, t0 + REVALIDATE_INTERVAL).is_none(),
        "at exact 1s without inflight lease, front + backing cache must miss"
    );
    // Simulate active single-flight revalidation lease in FILE_CACHE until t0 + 1250ms.
    {
        let mut c = lock_cache(&cache);
        let entry = c
            .entries
            .iter_mut()
            .find(|(k, _)| k.key == key && k.path.as_ref() == b"/app.js")
            .unwrap()
            .1;
        entry.inflight = Some((77, t0 + Duration::from_millis(1250)));
    }
    let clock_before_inflight = lock_cache(&cache).clock;
    let stale_warm = super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1100))
        .expect("stale hit under active inflight lease refreshes front cache");
    assert_eq!(stale_warm.body.as_deref(), Some(&b"ZSTD_PACKED_V1"[..]));
    let clock_after_inflight = lock_cache(&cache).clock;
    assert_eq!(clock_after_inflight, clock_before_inflight + 1);
    // Subsequent hit inside the 250ms inflight window serves from front cache lock-free!
    let stale_front = super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1249))
        .expect("subsequent hit during inflight window serves lock-free from front cache");
    assert_eq!(stale_front.body.as_deref(), Some(&b"ZSTD_PACKED_V1"[..]));
    assert_eq!(lock_cache(&cache).clock, clock_after_inflight);
    // Once inflight lease expires at 1250ms -> miss!
    assert!(super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1250)).is_none());
    // Hard 2s MAX_STALE_AGE overrides even a longer inflight deadline.
    {
        let mut c = lock_cache(&cache);
        let entry = c
            .entries
            .iter_mut()
            .find(|(k, _)| k.key == key && k.path.as_ref() == b"/app.js")
            .unwrap()
            .1;
        entry.inflight = Some((77, t0 + Duration::from_secs(5)));
    }
    assert!(super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1999)).is_some());
    assert!(
        super::try_fast_static_hit(&q_zst, t0 + super::MAX_STALE_AGE).is_none(),
        "hard 2s MAX_STALE_AGE must always miss"
    );

    // 7. Dropping an armed RevalidateGuard immediately clears inflight AND front cache.
    {
        let mut c = lock_cache(&cache);
        let entry = c
            .entries
            .iter_mut()
            .find(|(k, _)| k.key == key && k.path.as_ref() == b"/app.js")
            .unwrap()
            .1;
        entry.inflight = Some((88, t0 + Duration::from_millis(1500)));
    }
    assert!(super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1100)).is_some());
    drop(RevalidateGuard {
        cache: Arc::clone(&cache),
        key,
        path: Box::from(&b"/app.js"[..]),
        token: 88,
        active: true,
    });
    assert!(
        super::try_fast_static_hit(&q_zst, t0 + Duration::from_millis(1150)).is_none(),
        "dropping RevalidateGuard must immediately clear inflight lease in front cache"
    );

    // 8. update_cache and invalidate_cache immediately synchronize front cache.
    let v2_path = dir.write("app_v2.js", b"console.log('front-cache-v2');");
    let t1 = t0 + Duration::from_millis(1200);
    let v2_loaded = sample_loaded(&v2_path, b"console.log('front-cache-v2');", t1, 50, 51);
    update_cache(&cache, key, b"/app.js", &v2_loaded, &[], &[], None);
    let q_id = make_q(b"/app.js", None, false);
    let v2_hit = super::try_fast_static_hit(&q_id, t1 + Duration::from_millis(50))
        .expect("updated v2 must serve immediately");
    assert_eq!(
        v2_hit.body.as_deref(),
        Some(&b"console.log('front-cache-v2');"[..])
    );

    invalidate_cache(&cache, key, b"/app.js", 60, None);
    assert!(
        super::try_fast_static_hit(&q_id, t1 + Duration::from_millis(60)).is_none(),
        "invalidate_cache must evict front cache immediately"
    );

    // 9. Generation reload immediately clears front cache and rejects stale generation rollback.
    let gen2_key = FileCacheKey {
        generation: 2,
        ..key
    };
    let q_gen2 = super::FastStaticQuery {
        key: gen2_key,
        ..make_q(b"/big.bin", None, true)
    };
    assert!(super::try_fast_static_hit(&q_gen2, t1).is_none());
    assert_eq!(
        super::cache::front_cache_epoch(),
        CacheEpoch::new(key.instance, 2)
    );
    assert_eq!(super::cache::front_cache_len(), 0);
    // Seed gen2 and confirm an older gen1 lookup cannot roll back or clear gen2.
    let g2_path = dir.write("gen2.js", b"console.log('gen2');");
    let g2_loaded = sample_loaded(&g2_path, b"console.log('gen2');", t1, 70, 71);
    update_cache(&cache, gen2_key, b"/gen2.js", &g2_loaded, &[], &[], None);
    let q_g2 = super::FastStaticQuery {
        key: gen2_key,
        path: b"/gen2.js",
        head_only: false,
        can_stream: true,
        accept_encoding: None,
        encode: None,
        rules: &[],
    };
    assert_eq!(
        super::try_fast_static_hit(&q_g2, t1)
            .and_then(|h| h.body)
            .as_deref(),
        Some(&b"console.log('gen2');"[..])
    );
    assert!(super::try_fast_static_hit(&q_big_head, t1).is_none());
    assert_eq!(
        super::cache::front_cache_epoch(),
        CacheEpoch::new(key.instance, 2)
    );
    assert_eq!(
        super::try_fast_static_hit(&q_g2, t1)
            .and_then(|h| h.body)
            .as_deref(),
        Some(&b"console.log('gen2');"[..])
    );
}
