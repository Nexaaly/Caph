//! End-to-end integration tests for `Handler::Module` (HTTP/1.1, HTTP/2, and
//! HTTP/3 inline fast paths + slow path), per-port TLS isolation, live on-disk
//! TLS cert rotation via `watch_tls_files`, no-SNI `fallback`, and module
//! registration validation on load/reload.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::Write as _,
    net::{SocketAddr, TcpListener as StdTcpListener},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use caph_codec::base64::pem;
use caph_http::{
    h1::{Limits, ResponseHead},
    h2::{PREFACE, frame, setting},
    h3::frame::{FrameReader, Item, kind},
    hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder, FieldList},
    io::{flush, read_buf, write_all},
    qpack,
};
use caph_obs::tasks::Heartbeat;
use caph_proxy::{
    Listeners, Module, ModuleRegistry, ModuleRequest, ModuleResponse, Shared, accept_loop,
    watch_tls_files,
};
use caph_quic::{
    cid,
    conn::MIN_DATAGRAM_SIZE,
    crypto::{self, OneRttKeys, TAG_LEN},
    frame::{self as qframe, Frame as QFrame},
    packet::{self as qpacket, ConnectionId, Kind as QKind, Parsed as QParsed},
    params::TransportParams,
    ranges::RangeSet,
    streams::Reassembly,
    varint::Reader as VarintReader,
};
use caph_tls::selfsigned;
use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName},
    quic::{self as tls_quic, KeyChange, Keys, Version as QuicVersion},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("caph-mod-test-{name}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_cert_pair(dir: &TempDir, prefix: &str, names: &[&str]) -> (PathBuf, PathBuf, Vec<u8>) {
    let issued = selfsigned::generate(names, Duration::from_secs(3600), &[]).unwrap();
    let cert_path = dir.0.join(format!("{prefix}.cert.pem"));
    let key_path = dir.0.join(format!("{prefix}.key.pem"));
    std::fs::write(&cert_path, pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(&key_path, pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    (cert_path, key_path, issued.cert_der)
}

fn client_tls_config(certs_der: &[&[u8]], alpn: &[&[u8]], enable_sni: bool) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for der in certs_der {
        roots.add(CertificateDer::from(der.to_vec())).unwrap();
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.enable_sni = enable_sni;
    Arc::new(cfg)
}

// ---------------------------------------------------------------------------
// Test Modules
// ---------------------------------------------------------------------------

/// `GET/HEAD /baseline2?a=13&b=42` -> JSON `{"sum":55}` (explicitly opts out of
/// request headers to hit inline H2/H3 fast paths).
struct SumModule;

impl Module for SumModule {
    fn needs_headers(&self) -> bool {
        false
    }

    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        let mut a: i64 = 0;
        let mut b: i64 = 0;
        for pair in req.query.split(|&c| c == b'&') {
            if let Some(val) = pair.strip_prefix(b"a=")
                && let Ok(s) = std::str::from_utf8(val)
                && let Ok(n) = s.parse::<i64>()
            {
                a = n;
            } else if let Some(val) = pair.strip_prefix(b"b=")
                && let Ok(s) = std::str::from_utf8(val)
                && let Ok(n) = s.parse::<i64>()
            {
                b = n;
            }
        }
        resp.set_status(200);
        resp.set_content_type(b"application/json");
        resp.push_header(b"X-Module", b"sum");
        let _ = write!(resp.body_mut(), "{{\"sum\":{}}}", a + b);
    }
}

/// `POST /spec` / `OPTIONS /spec`: accepts bodies up to 4 KiB and echoes method + body.
struct SpecBodyModule;

impl Module for SpecBodyModule {
    fn accepts_body(&self) -> bool {
        true
    }

    fn max_body_bytes(&self) -> usize {
        4096
    }

    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        if req.method == b"OPTIONS" {
            resp.set_status(204);
            resp.push_header(b"Allow", b"GET, POST, OPTIONS");
            // Even if a buggy module writes body bytes on 204, Caph must suppress them.
            resp.set_body(b"must-be-suppressed");
            return;
        }
        resp.set_status(200);
        resp.set_content_type(b"text/plain");
        resp.body_mut().extend_from_slice(req.method);
        resp.body_mut().push(b':');
        resp.body_mut().extend_from_slice(req.body);
    }
}

/// `GET /spec/headers`: inspects request headers using the default
/// `Module::needs_headers() == true` (no explicit override needed!).
struct HeaderEchoModule;

impl Module for HeaderEchoModule {
    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.set_status(200);
        resp.set_content_type(b"text/plain");
        let echo = req.headers.get(b"x-echo").unwrap_or(b"none");
        let count = req.headers.iter().count();
        let _ = write!(
            resp.body_mut(),
            "echo={};count={count}",
            String::from_utf8_lossy(echo)
        );
    }
}

/// Attempts unsafe/framing/duplicate single-value headers so tests verify Caph
/// strips them on every wire protocol (explicitly opts into inline fast paths).
struct UntrustedHeaderModule;

impl Module for UntrustedHeaderModule {
    fn needs_headers(&self) -> bool {
        false
    }

    fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.set_status(200);
        resp.set_content_type(b"text/plain");
        resp.push_header(b"X-Good", b"safe-value");
        resp.push_header(b"X-Crlf", b"bad\r\nX-Injected: pwn");
        resp.push_header(b"X-Lf", b"bad\ninjected");
        resp.push_header(b"X-Nul", b"bad\0nul");
        resp.push_header(b"Bad Name", b"nope");
        resp.push_header(b"Content-Length", b"99999");
        resp.push_header(b"Transfer-Encoding", b"chunked");
        resp.push_header(b"Connection", b"keep-alive");
        resp.push_header(b"Date", b"Wed, 01 Jan 2020 00:00:00 GMT");
        resp.push_header(b"Content-Type", b"text/evil");
        resp.set_body(b"clean");
    }
}

fn standard_registry() -> ModuleRegistry {
    let mut reg = ModuleRegistry::new();
    reg.register("sum", Arc::new(SumModule));
    reg.register("spec_body", Arc::new(SpecBodyModule));
    reg.register("header_echo", Arc::new(HeaderEchoModule));
    reg.register("untrusted_headers", Arc::new(UntrustedHeaderModule));
    reg
}

// ---------------------------------------------------------------------------
// HTTP/1.1 client helper
// ---------------------------------------------------------------------------

async fn read_h1_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    head_only: bool,
) -> (Vec<u8>, ResponseHead, Vec<u8>) {
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("H1 head timeout")
            .unwrap();
        assert!(
            n > 0,
            "unexpected EOF before end of H1 head: {:?}",
            String::from_utf8_lossy(buf)
        );
    };
    let raw_head = buf[..split].to_vec();
    let mut parsed = ResponseHead::new();
    parsed
        .parse(&raw_head, &Limits::default())
        .unwrap_or_else(|e| {
            panic!(
                "invalid H1 response head ({e}): {}",
                String::from_utf8_lossy(&raw_head)
            )
        });
    let cl = if head_only || matches!(parsed.status(), 204 | 304) {
        0
    } else {
        parsed.content_length().unwrap_or(0) as usize
    };
    while buf.len() < split + cl {
        let n = tokio::time::timeout(Duration::from_secs(3), read_buf(stream, buf))
            .await
            .expect("H1 body timeout")
            .unwrap();
        assert!(n > 0, "unexpected EOF mid-body");
    }
    let body = buf[split..split + cl].to_vec();
    buf.drain(..split + cl);
    (raw_head, parsed, body)
}

// ---------------------------------------------------------------------------
// HTTP/2 pure-Rust client helper
// ---------------------------------------------------------------------------

type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;
type StreamResponses = BTreeMap<u32, (HeaderPairs, Vec<u8>, bool)>;

struct H2Client {
    tls: caph_tls::TlsStream<TcpStream, rustls::ClientConnection>,
    enc: HpackEncoder,
    dec: HpackDecoder,
    rx: Vec<u8>,
    next_stream: u32,
    responses: StreamResponses,
}

impl H2Client {
    async fn connect(addr: SocketAddr, cfg: Arc<ClientConfig>, sni: &str) -> Self {
        Self::connect_with_window(addr, cfg, sni, 1 << 20, Some(8 << 20)).await
    }

    async fn connect_with_window(
        addr: SocketAddr,
        cfg: Arc<ClientConfig>,
        sni: &str,
        initial_window: u32,
        conn_window_inc: Option<u32>,
    ) -> Self {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls =
            caph_tls::stream::connect(tcp, cfg, ServerName::try_from(sni.to_owned()).unwrap())
                .await
                .unwrap();
        assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
        let mut init = PREFACE.to_vec();
        frame::settings(
            &mut init,
            &[
                (setting::MAX_CONCURRENT_STREAMS, 256),
                (setting::INITIAL_WINDOW_SIZE, initial_window),
            ],
        );
        if let Some(inc) = conn_window_inc {
            frame::window_update(&mut init, 0, inc);
        }
        write_all(&mut tls, &init).await.unwrap();
        flush(&mut tls).await.unwrap();
        Self {
            tls,
            enc: HpackEncoder::new(),
            dec: HpackDecoder::new(4096),
            rx: Vec::new(),
            next_stream: 1,
            responses: BTreeMap::new(),
        }
    }

    async fn send_window_update(&mut self, stream: u32, inc: u32) {
        let mut wire = Vec::new();
        frame::window_update(&mut wire, stream, inc);
        write_all(&mut self.tls, &wire).await.unwrap();
        flush(&mut self.tls).await.unwrap();
    }

    fn next_id(&mut self) -> u32 {
        let id = self.next_stream;
        self.next_stream += 2;
        id
    }

    fn encode_request_wire(
        &mut self,
        method: &str,
        authority: &str,
        path: &str,
        extra: &[(&[u8], &[u8])],
        body: Option<&[u8]>,
        wire: &mut Vec<u8>,
    ) -> u32 {
        let sid = self.next_id();
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", method.as_bytes()),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
        ];
        fields.extend_from_slice(extra);
        let mut block = Vec::new();
        self.enc.encode(fields.into_iter(), &mut block);
        match body {
            None => frame::headers(wire, sid, &block, true, 16_384),
            Some(payload) => {
                frame::headers(wire, sid, &block, false, 16_384);
                if payload.is_empty() {
                    frame::data(wire, sid, &[], true);
                } else {
                    let mut chunks = payload.chunks(16_384).peekable();
                    while let Some(chunk) = chunks.next() {
                        frame::data(wire, sid, chunk, chunks.peek().is_none());
                    }
                }
            }
        }
        sid
    }

    async fn send_request(
        &mut self,
        method: &str,
        authority: &str,
        path: &str,
        extra: &[(&[u8], &[u8])],
        body: Option<&[u8]>,
    ) -> u32 {
        let mut wire = Vec::new();
        let sid = self.encode_request_wire(method, authority, path, extra, body, &mut wire);
        write_all(&mut self.tls, &wire).await.unwrap();
        flush(&mut self.tls).await.unwrap();
        sid
    }

    async fn recv_stream(&mut self, stream: u32) -> (HeaderPairs, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            while self.rx.len() >= frame::HEADER_LEN {
                let hdr =
                    frame::FrameHeader::parse(self.rx[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                if end > self.rx.len() {
                    break;
                }
                let payload = self.rx[frame::HEADER_LEN..end].to_vec();
                self.rx.drain(..end);
                match hdr.kind {
                    frame::SETTINGS if !hdr.has(frame::ACK) => {
                        let mut ack = Vec::new();
                        frame::settings_ack(&mut ack);
                        write_all(&mut self.tls, &ack).await.unwrap();
                        flush(&mut self.tls).await.unwrap();
                    }
                    frame::HEADERS => {
                        let mut list = FieldList::default();
                        self.dec
                            .decode(&payload, 64 * 1024, &mut list)
                            .expect("HPACK decode must stay bit-exact");
                        let entry = self.responses.entry(hdr.stream).or_default();
                        entry.0 = list.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
                        if hdr.has(frame::END_STREAM) {
                            entry.2 = true;
                        }
                    }
                    frame::DATA => {
                        let entry = self.responses.entry(hdr.stream).or_default();
                        entry.1.extend_from_slice(&payload);
                        if hdr.has(frame::END_STREAM) {
                            entry.2 = true;
                        }
                    }
                    _ => {}
                }
            }
            if self.responses.get(&stream).is_some_and(|r| r.2) {
                let (h, b, _) = self.responses.remove(&stream).unwrap();
                return (h, b);
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!left.is_zero(), "timed out waiting for H2 stream {stream}");
            let n = tokio::time::timeout(left, read_buf(&mut self.tls, &mut self.rx))
                .await
                .expect("H2 read timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for H2 stream {stream}");
        }
    }
}

fn h2_header_map(headers: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(n, v)| {
            (
                String::from_utf8_lossy(n).into_owned(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// HTTP/3 pure-Rust real-UDP QUIC client helper
// ---------------------------------------------------------------------------

struct UdpH3Client {
    socket: UdpSocket,
    server: SocketAddr,
    tls: tls_quic::ClientConnection,
    keys: [Option<Keys>; 2],
    one_rtt: Option<OneRttKeys>,
    level: usize,
    crypto_out: [Vec<u8>; 3],
    crypto_sent: [u64; 3],
    crypto_in: [Reassembly; 3],
    next_pn: [u64; 3],
    received: [RangeSet; 3],
    ack_owed: [bool; 3],
    scid: ConnectionId,
    dcid: ConnectionId,
    stream_offsets: HashMap<u64, u64>,
    queued: VecDeque<(u64, u64, Vec<u8>, bool)>,
    recv_streams: HashMap<u64, (Reassembly, Option<u64>, Vec<u8>, bool)>,
    resets: HashMap<u64, u64>,
    next_bidi: u64,
    closed: Option<u64>,
}

impl UdpH3Client {
    async fn connect(server: SocketAddr, cfg: Arc<ClientConfig>, sni: &str) -> Self {
        Self::connect_with_settings(server, cfg, sni, &[]).await
    }

    async fn connect_with_settings(
        server: SocketAddr,
        cfg: Arc<ClientConfig>,
        sni: &str,
        settings: &[(u64, u64)],
    ) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let scid = cid::generate();
        let dcid = ConnectionId::new(&cid::random::<12>()).unwrap();
        let mut params = Vec::new();
        TransportParams {
            initial_source_connection_id: Some(scid),
            initial_max_data: 4 << 20,
            initial_max_stream_data_bidi_local: 1 << 20,
            initial_max_stream_data_bidi_remote: 1 << 20,
            initial_max_stream_data_uni: 256 * 1024,
            initial_max_streams_bidi: 128,
            initial_max_streams_uni: 8,
            max_idle_timeout: 30_000,
            ..TransportParams::default()
        }
        .encode(&mut params);
        let name = ServerName::try_from(sni.to_owned()).unwrap();
        let tls = tls_quic::ClientConnection::new(cfg, QuicVersion::V1, name, params).unwrap();
        let suite = aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let mut client = Self {
            socket,
            server,
            tls,
            keys: [
                Some(suite.keys(dcid.as_slice(), rustls::Side::Client, QuicVersion::V1)),
                None,
            ],
            one_rtt: None,
            level: 0,
            crypto_out: Default::default(),
            crypto_sent: [0; 3],
            crypto_in: Default::default(),
            next_pn: [0; 3],
            received: Default::default(),
            ack_owed: [false; 3],
            scid,
            dcid,
            stream_offsets: HashMap::new(),
            queued: VecDeque::new(),
            recv_streams: HashMap::new(),
            resets: HashMap::new(),
            next_bidi: 0,
            closed: None,
        };
        client.drive_tls();
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.tls.is_handshaking() && Instant::now() < deadline {
            client.pump_once(Duration::from_millis(20)).await;
        }
        assert!(
            !client.tls.is_handshaking() && client.one_rtt.is_some(),
            "QUIC handshake failed (closed={:?})",
            client.closed
        );
        // Open client H3 control stream (uni stream 2) with SETTINGS.
        let mut ctrl = vec![0x00]; // control stream type
        caph_http::h3::frame::write_settings(&mut ctrl, settings);
        client.queue_stream(2, &ctrl, false);
        client.flush_tx().await;
        client
    }

    fn peer_leaf_cert(&self) -> Vec<u8> {
        self.tls.peer_certificates().expect("peer cert")[0]
            .as_ref()
            .to_vec()
    }

    fn drive_tls(&mut self) {
        loop {
            let mut out = Vec::new();
            let change = self.tls.write_hs(&mut out);
            self.crypto_out[self.level].extend_from_slice(&out);
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.keys[1] = Some(keys);
                    self.level = 1;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRttKeys::new(keys, next));
                    self.level = 2;
                }
                None => break,
            }
        }
    }

    fn queue_stream(&mut self, id: u64, data: &[u8], fin: bool) {
        let off = *self.stream_offsets.entry(id).or_insert(0);
        if data.is_empty() {
            self.queued.push_back((id, off, Vec::new(), fin));
            return;
        }
        let mut pos = 0;
        while pos < data.len() {
            let end = (pos + 900).min(data.len());
            let is_last = end == data.len();
            self.queued.push_back((
                id,
                off + pos as u64,
                data[pos..end].to_vec(),
                fin && is_last,
            ));
            pos = end;
        }
        *self.stream_offsets.get_mut(&id).unwrap() += data.len() as u64;
    }

    fn next_datagram(&mut self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut initial = false;
        for level in 0..3 {
            let has_keys = if level == 2 {
                self.one_rtt.is_some() && !self.tls.is_handshaking()
            } else {
                self.keys[level].is_some()
            };
            let has_ops = level == 2 && !self.queued.is_empty();
            if !has_keys || (self.crypto_out[level].is_empty() && !self.ack_owed[level] && !has_ops)
            {
                continue;
            }
            let start = buf.len();
            let pn = self.next_pn[level];
            self.next_pn[level] += 1;
            let (length_at, pn_at) = if level == 2 {
                let phase = self.one_rtt.as_ref().unwrap().phase();
                (
                    None,
                    qpacket::write_short_header(&mut buf, &self.dcid, false, phase, pn, 2),
                )
            } else {
                let kind = if level == 0 {
                    QKind::Initial
                } else {
                    QKind::Handshake
                };
                let (l, p) =
                    qpacket::write_long_header(&mut buf, kind, &self.dcid, &self.scid, pn, 2);
                (Some(l), p)
            };
            let header_end = buf.len();
            if !self.received[level].is_empty() {
                qframe::write_ack(&mut buf, &self.received[level], 0);
                self.ack_owed[level] = false;
            }
            let room = (MIN_DATAGRAM_SIZE - TAG_LEN).saturating_sub(buf.len() + 8);
            let n = self.crypto_out[level].len().min(room);
            if n > 0 {
                let data: Vec<u8> = self.crypto_out[level].drain(..n).collect();
                qframe::write_crypto(&mut buf, self.crypto_sent[level], &data);
                self.crypto_sent[level] += n as u64;
                initial |= level == 0;
            }
            if level == 2
                && let Some((id, off, data, fin)) = self.queued.pop_front()
            {
                qframe::write_stream(&mut buf, id, off, &data, fin, true);
            }
            if initial && level == 0 {
                let target = MIN_DATAGRAM_SIZE - TAG_LEN;
                buf.resize(target.max(buf.len()), 0);
            }
            if buf.len() < pn_at + 4 {
                buf.resize(pn_at + 4, 0);
            }
            if let Some(at) = length_at {
                let length = buf.len() - pn_at + TAG_LEN;
                qpacket::patch_length(&mut buf, at, length);
            }
            if level == 2 {
                self.one_rtt
                    .as_mut()
                    .unwrap()
                    .seal(&mut buf, start, pn_at, header_end, pn);
            } else {
                let keys = self.keys[level].as_ref().unwrap();
                crypto::seal(
                    &mut buf,
                    start,
                    pn_at,
                    header_end,
                    pn,
                    &*keys.local.packet,
                    &*keys.local.header,
                );
            }
        }
        (!buf.is_empty()).then_some(buf)
    }

    async fn flush_tx(&mut self) {
        while let Some(dgram) = self.next_datagram() {
            let _ = self.socket.send_to(&dgram, self.server).await;
        }
    }

    fn receive(&mut self, mut datagram: Vec<u8>) {
        let mut offset = 0;
        while offset < datagram.len() {
            let packet = &mut datagram[offset..];
            let Some(QParsed::Packet(header)) = qpacket::parse(packet, cid::LOCAL_CID_LEN) else {
                return;
            };
            let (kind, scid, pn_offset, end) =
                (header.kind, header.scid, header.pn_offset, header.end);
            offset += end;
            let packet = &mut packet[..end];
            let level = match kind {
                QKind::Initial => 0,
                QKind::Handshake => 1,
                _ => 2,
            };
            if level < 2 {
                self.dcid = scid;
            }
            let largest = self.received[level].max();
            let (unmasked, len) = if level == 2 {
                let Some(keys) = self.one_rtt.as_mut() else {
                    return;
                };
                let Some(u) = crypto::unmask(packet, pn_offset, largest, keys.header_remote())
                else {
                    return;
                };
                let Some((len, _)) = keys.open(packet, &u) else {
                    return;
                };
                (u, len)
            } else {
                let Some(keys) = self.keys[level].as_ref() else {
                    return;
                };
                let Some(u) = crypto::unmask(packet, pn_offset, largest, &*keys.remote.header)
                else {
                    return;
                };
                let Some(len) = crypto::open(packet, &u, &*keys.remote.packet) else {
                    return;
                };
                (u, len)
            };
            self.received[level].insert(unmasked.pn..unmasked.pn + 1);
            let payload = packet[unmasked.header_end..unmasked.header_end + len].to_vec();
            let mut r = VarintReader::new(&payload);
            while !r.is_empty() {
                let Ok(frame) = qframe::parse(&mut r) else {
                    return;
                };
                if frame.is_ack_eliciting() {
                    self.ack_owed[level] = true;
                }
                match frame {
                    QFrame::Crypto { offset, data } => {
                        self.crypto_in[level].insert(offset, data);
                        let n = self.crypto_in[level].readable();
                        if n > 0 {
                            self.tls.read_hs(self.crypto_in[level].peek()).unwrap();
                            self.crypto_in[level].consume(n);
                            self.drive_tls();
                        }
                    }
                    QFrame::Stream {
                        id,
                        offset,
                        data,
                        fin,
                    } => {
                        let entry = self
                            .recv_streams
                            .entry(id)
                            .or_insert_with(|| (Reassembly::default(), None, Vec::new(), false));
                        entry.0.insert(offset, data);
                        if fin {
                            entry.1 = Some(offset + data.len() as u64);
                        }
                        let n = entry.0.readable();
                        if n > 0 {
                            entry.2.extend_from_slice(entry.0.peek());
                            entry.0.consume(n);
                        }
                        if let Some(end) = entry.1
                            && entry.0.read_offset() >= end
                        {
                            entry.3 = true;
                        }
                    }
                    QFrame::ResetStream { id, error, .. } => {
                        self.resets.insert(id, error);
                    }
                    QFrame::ConnectionClose { error, .. } if self.closed.is_none() => {
                        self.closed = Some(error);
                    }
                    _ => {}
                }
            }
        }
    }

    async fn pump_once(&mut self, wait: Duration) {
        self.flush_tx().await;
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok((n, _))) = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await {
            self.receive(buf[..n].to_vec());
            for _ in 0..16 {
                match self.socket.try_recv_from(&mut buf) {
                    Ok((n, _)) => self.receive(buf[..n].to_vec()),
                    Err(_) => break,
                }
            }
            self.flush_tx().await;
        }
    }

    async fn request_expect_reset(&mut self, method: &str, authority: &str, path: &str) -> u64 {
        let sid = self.next_bidi;
        self.next_bidi += 4;
        let fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", method.as_bytes()),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
        ];
        let mut encoded_headers = Vec::new();
        qpack::encode(fields, &mut encoded_headers);
        let mut wire = Vec::new();
        caph_http::h3::frame::write_headers(&mut wire, &encoded_headers);
        self.queue_stream(sid, &wire, true);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            self.pump_once(Duration::from_millis(10)).await;
            if let Some(code) = self.resets.remove(&sid) {
                return code;
            }
        }
        panic!("expected RESET_STREAM on H3 stream {sid}, none received");
    }

    async fn request(
        &mut self,
        method: &str,
        authority: &str,
        path: &str,
        extra: &[(&[u8], &[u8])],
        body: Option<&[u8]>,
    ) -> (BTreeMap<String, String>, Vec<u8>) {
        let sid = self.next_bidi;
        self.next_bidi += 4;
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", method.as_bytes()),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
        ];
        fields.extend_from_slice(extra);
        let mut encoded_headers = Vec::new();
        qpack::encode(fields, &mut encoded_headers);
        let mut wire = Vec::new();
        caph_http::h3::frame::write_headers(&mut wire, &encoded_headers);
        if let Some(payload) = body {
            caph_http::h3::frame::write_header(&mut wire, kind::DATA, payload.len());
            wire.extend_from_slice(payload);
        }
        self.queue_stream(sid, &wire, true);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            self.pump_once(Duration::from_millis(10)).await;
            if self.recv_streams.get(&sid).is_some_and(|s| s.3) {
                break;
            }
        }
        let (_, _, raw, fin) = self
            .recv_streams
            .remove(&sid)
            .unwrap_or_else(|| panic!("no H3 response on stream {sid}"));
        assert!(fin, "H3 response stream {sid} missing FIN");
        decode_h3_response(&raw)
    }
}

fn decode_h3_response(wire: &[u8]) -> (BTreeMap<String, String>, Vec<u8>) {
    let mut reader = FrameReader::default();
    reader.push(wire);
    let mut headers = BTreeMap::new();
    let mut body = Vec::new();
    let limit = caph_http::h3::H3Error::new(caph_http::h3::code::EXCESSIVE_LOAD, "too big");
    while let Some(item) = reader.next(64 * 1024, limit).unwrap() {
        match item {
            Item::Frame {
                ty: kind::HEADERS,
                payload,
            } => {
                let mut list = FieldList::default();
                qpack::decode(&payload, 64 * 1024, &mut list).unwrap();
                for (n, v) in list.iter() {
                    headers.insert(
                        String::from_utf8_lossy(n).into_owned(),
                        String::from_utf8_lossy(v).into_owned(),
                    );
                }
            }
            Item::Data(chunk) => body.extend_from_slice(&chunk),
            _ => {}
        }
    }
    assert!(reader.at_boundary(), "truncated H3 frame in response");
    (headers, body)
}

// ---------------------------------------------------------------------------
// 1. HTTP/1.1 module tests (fast path + slow path + bodyful + errors + security)
// ---------------------------------------------------------------------------

#[test]
fn h1_module_fast_path_query_bodies_head_options_headers_413_close_and_security() {
    block_on(async {
        let port = free_port();
        let cfg_str = format!(
            "{{\n  accessLog off\n}}\n\
             http://localhost:{port} {{\n\
               responseHeader X-Site \"static-ok\"\n\
               module /baseline2 sum\n\
               module /spec/headers header_echo\n\
               module /spec spec_body\n\
               module /unsafe untrusted_headers\n\
             }}\n"
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();

        // Persistent keep-alive connection exercising fast path across GET, POST CL,
        // POST chunked, HEAD, OPTIONS, /spec/headers, header sanitization, and Connection: close.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();

        // 1. GET query sum on H1 fast path (`date:` lowercase proves fast path!).
        write_all(
            &mut stream,
            format!("GET /baseline2?a=13&b=42 HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(
            raw.windows(6).any(|w| w == b"date: "),
            "expected H1 fast path: {}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(head.status(), 200);
        assert_eq!(head.header(b"content-type"), Some(&b"application/json"[..]));
        assert_eq!(head.header(b"x-module"), Some(&b"sum"[..]));
        assert_eq!(head.header(b"x-site"), Some(&b"static-ok"[..]));
        assert_eq!(body, br#"{"sum":55}"#);

        // 2. POST Content-Length on H1 fast path.
        let payload = b"hello-content-length";
        write_all(
            &mut stream,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                std::str::from_utf8(payload).unwrap()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(raw.windows(6).any(|w| w == b"date: "));
        assert_eq!(head.status(), 200);
        assert_eq!(body, b"POST:hello-content-length");

        // 3. POST Transfer-Encoding: chunked on H1 fast path (keep-alive stays synced!).
        write_all(
            &mut stream,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nchunk\r\n7\r\n-ed-ok!\r\n0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(raw.windows(6).any(|w| w == b"date: "));
        assert_eq!(head.status(), 200);
        assert_eq!(body, b"POST:chunk-ed-ok!");

        // 4. HEAD returns exact Content-Length with ZERO body bytes on wire.
        write_all(
            &mut stream,
            format!("HEAD /baseline2?a=13&b=42 HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, true).await;
        assert!(raw.windows(6).any(|w| w == b"date: "));
        assert_eq!(head.status(), 200);
        assert_eq!(head.content_length(), Some(10));
        assert!(body.is_empty());

        // 5. OPTIONS /spec -> 204 No Content with Allow, no Content-Length, no body.
        write_all(
            &mut stream,
            format!("OPTIONS /spec HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(raw.windows(6).any(|w| w == b"date: "));
        assert_eq!(head.status(), 204);
        assert_eq!(head.header(b"allow"), Some(&b"GET, POST, OPTIONS"[..]));
        assert_eq!(head.content_length(), None);
        assert!(body.is_empty());

        // 6. /spec/headers reads request headers via ModuleHeaders::Head on H1 fast path.
        write_all(
            &mut stream,
            format!(
                "GET /spec/headers HTTP/1.1\r\nHost: localhost:{port}\r\nX-Echo: alpha-1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head.status(), 200);
        let body_text = String::from_utf8(body).unwrap();
        assert!(body_text.starts_with("echo=alpha-1;count="), "{body_text}");

        // 7. Header sanitization strips CR/LF, NUL, invalid names, Content-Length, Connection.
        write_all(
            &mut stream,
            format!("GET /unsafe HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head.status(), 200);
        assert_eq!(head.header(b"x-good"), Some(&b"safe-value"[..]));
        assert_eq!(head.header(b"x-crlf"), None);
        assert_eq!(head.header(b"x-injected"), None);
        assert_eq!(head.header(b"x-lf"), None);
        assert_eq!(head.header(b"x-nul"), None);
        assert_eq!(head.header(b"content-type"), Some(&b"text/plain"[..]));
        assert_eq!(
            raw.windows(14)
                .filter(|w| w.eq_ignore_ascii_case(b"\r\ncontent-type"))
                .count(),
            1,
            "duplicate Content-Type leaked: {}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(
            raw.windows(7)
                .filter(|w| w.eq_ignore_ascii_case(b"\r\ndate:"))
                .count(),
            1,
            "duplicate Date leaked: {}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(head.content_length(), Some(5));
        assert!(
            !String::from_utf8_lossy(&raw).contains("X-Injected"),
            "injected header leaked: {}",
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(body, b"clean");

        // 8. Connection: close on fast path emits Connection: close and closes TCP cleanly.
        write_all(
            &mut stream,
            format!(
                "GET /baseline2?a=1&b=2 HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(raw.windows(6).any(|w| w == b"date: "));
        assert_eq!(head.status(), 200);
        assert_eq!(head.header(b"connection"), Some(&b"close"[..]));
        assert_eq!(body, br#"{"sum":3}"#);
        assert_eq!(read_buf(&mut stream, &mut buf).await.unwrap(), 0);

        // 9. Oversize Content-Length (> 4096 max_body_bytes) returns 413 + Connection: close.
        let mut s_big = TcpStream::connect(addr).await.unwrap();
        let mut b_big = Vec::new();
        write_all(
            &mut s_big,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 8192\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw, head, _body) = read_h1_response(&mut s_big, &mut b_big, false).await;
        assert_eq!(head.status(), 413);
        assert_eq!(head.header(b"connection"), Some(&b"close"[..]));

        // 10. Oversize chunked body (> 4096) returns 413 + Connection: close.
        let mut s_big_chunk = TcpStream::connect(addr).await.unwrap();
        let mut b_big_chunk = Vec::new();
        let chunk_5k = "a".repeat(5000);
        write_all(
            &mut s_big_chunk,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 {:x}\r\n{chunk_5k}\r\n0\r\n\r\n",
                chunk_5k.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw, head, _body) = read_h1_response(&mut s_big_chunk, &mut b_big_chunk, false).await;
        assert_eq!(head.status(), 413);

        // 11. Malformed chunked body returns 400 Bad Request.
        let mut s_bad = TcpStream::connect(addr).await.unwrap();
        let mut b_bad = Vec::new();
        write_all(
            &mut s_bad,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 ZZZZ\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw, head, _body) = read_h1_response(&mut s_bad, &mut b_bad, false).await;
        assert_eq!(head.status(), 400);

        // 12. Slow path: non-canonical path `/sub/../baseline2?a=20&b=22`,
        // POST to `!accepts_body()` module (drains small body), and `Expect: 100-continue`.
        let mut s_slow = TcpStream::connect(addr).await.unwrap();
        let mut b_slow = Vec::new();
        write_all(
            &mut s_slow,
            format!("GET /sub/../baseline2?a=20&b=22 HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (raw, head, body) = read_h1_response(&mut s_slow, &mut b_slow, false).await;
        assert!(
            raw.windows(6).any(|w| w == b"Date: "),
            "non-canonical target must take slow path"
        );
        assert_eq!(head.status(), 200);
        assert_eq!(head.header(b"content-type"), Some(&b"application/json"[..]));
        assert_eq!(head.header(b"x-module"), Some(&b"sum"[..]));
        assert_eq!(head.header(b"x-site"), Some(&b"static-ok"[..]));
        assert_eq!(body, br#"{"sum":42}"#);

        // POST to `!accepts_body()` module falls through cleanly, drains body, keeps connection alive.
        write_all(
            &mut s_slow,
            format!(
                "POST /baseline2?a=5&b=6 HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 7\r\n\r\nignored"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw, head, body) = read_h1_response(&mut s_slow, &mut b_slow, false).await;
        assert_eq!(head.status(), 200);
        assert_eq!(body, br#"{"sum":11}"#);

        // `Expect: 100-continue` on POST /spec gets 100 Continue before reading body.
        write_all(
            &mut s_slow,
            format!(
                "POST /spec HTTP/1.1\r\nHost: localhost:{port}\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_raw_100, head_100, _) = read_h1_response(&mut s_slow, &mut b_slow, true).await;
        assert_eq!(head_100.status(), 100);
        write_all(&mut s_slow, b"continued").await.unwrap();
        let (_raw, head, body) = read_h1_response(&mut s_slow, &mut b_slow, false).await;
        assert_eq!(head.status(), 200);
        assert_eq!(body, b"POST:continued");

        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 2. HTTP/2 module tests (inline fast path + 100 concurrent streams + POST + headers)
// ---------------------------------------------------------------------------

#[test]
fn h2_module_inline_fast_path_100_streams_bodyful_post_and_headers() {
    block_on(async {
        let dir = TempDir::new("h2-mod");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "h2", &["localhost"]);
        let port = free_port();
        let cfg_str = format!(
            "{{\n  accessLog off\n}}\n\
             https://localhost:{port} {{\n\
               tls {} {}\n\
               responseHeader X-Site \"h2-ok\"\n\
               module /baseline2 sum\n\
               module /spec/headers header_echo\n\
               module /spec spec_body\n\
               module /unsafe untrusted_headers\n\
             }}\n",
            cert_path.display(),
            key_path.display()
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            listener,
            port,
            true,
            stop_rx,
        ));

        let client_cfg = client_tls_config(&[&cert_der], &[b"h2"], true);
        let mut client = H2Client::connect(addr, client_cfg, "localhost").await;
        let auth = format!("localhost:{port}");

        // 1. Single inline fast-path GET /baseline2?a=13&b=42.
        let sid = client
            .send_request("GET", &auth, "/baseline2?a=13&b=42", &[], None)
            .await;
        let (hdrs, body) = client.recv_stream(sid).await;
        let map = h2_header_map(&hdrs);
        assert_eq!(map.get(":status").map(String::as_str), Some("200"));
        assert_eq!(
            map.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(map.get("x-module").map(String::as_str), Some("sum"));
        assert_eq!(map.get("x-site").map(String::as_str), Some("h2-ok"));
        assert_eq!(body, br#"{"sum":55}"#);

        // 2. 100 concurrent streams pipelined in one burst over the same H2 connection.
        let mut wire = Vec::new();
        let mut expected = Vec::with_capacity(100);
        for i in 0..100i64 {
            let path = format!("/baseline2?a={i}&b=100");
            let sid = client.encode_request_wire("GET", &auth, &path, &[], None, &mut wire);
            expected.push((sid, format!("{{\"sum\":{}}}", i + 100)));
        }
        write_all(&mut client.tls, &wire).await.unwrap();
        flush(&mut client.tls).await.unwrap();
        for (sid, want) in expected {
            let (hdrs, body) = client.recv_stream(sid).await;
            let map = h2_header_map(&hdrs);
            assert_eq!(map.get(":status").map(String::as_str), Some("200"));
            assert_eq!(body, want.as_bytes(), "stream {sid}");
        }

        // 3. HEAD on H2 inline fast path: Content-Length present, zero DATA payload.
        let sid = client
            .send_request("HEAD", &auth, "/baseline2?a=13&b=42", &[], None)
            .await;
        let (hdrs, body) = client.recv_stream(sid).await;
        let map = h2_header_map(&hdrs);
        assert_eq!(map.get(":status").map(String::as_str), Some("200"));
        assert_eq!(map.get("content-length").map(String::as_str), Some("10"));
        assert!(body.is_empty());

        // 4. Bodyful POST /spec over H2 (falls through to serve_request).
        let sid = client
            .send_request(
                "POST",
                &auth,
                "/spec",
                &[(b"content-length", b"11")],
                Some(b"h2-post-yes"),
            )
            .await;
        let (hdrs, body) = client.recv_stream(sid).await;
        let map = h2_header_map(&hdrs);
        assert_eq!(map.get(":status").map(String::as_str), Some("200"));
        assert_eq!(body, b"POST:h2-post-yes");

        // 5. /spec/headers (`needs_headers() == true`) falls through cleanly with full headers.
        let sid = client
            .send_request(
                "GET",
                &auth,
                "/spec/headers",
                &[(b"x-echo", b"from-h2")],
                None,
            )
            .await;
        let (hdrs, body) = client.recv_stream(sid).await;
        let map = h2_header_map(&hdrs);
        assert_eq!(map.get(":status").map(String::as_str), Some("200"));
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("echo=from-h2;count="), "{text}");

        // 6. Unsafe/framing headers stripped on H2 inline fast path too.
        let sid = client
            .send_request("GET", &auth, "/unsafe", &[], None)
            .await;
        let (hdrs, body) = client.recv_stream(sid).await;
        let map = h2_header_map(&hdrs);
        assert_eq!(map.get(":status").map(String::as_str), Some("200"));
        assert_eq!(map.get("x-good").map(String::as_str), Some("safe-value"));
        assert!(!map.contains_key("x-crlf"));
        assert!(!map.contains_key("x-injected"));
        assert!(!map.contains_key("connection"));
        assert_eq!(map.get("content-length").map(String::as_str), Some("5"));
        assert_eq!(
            hdrs.iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(b"date"))
                .count(),
            1,
            "Date header must not be duplicated on H2"
        );
        assert_eq!(
            hdrs.iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-type"))
                .count(),
            1,
            "Content-Type header must not be duplicated on H2"
        );
        assert_eq!(body, b"clean");

        // 7. Oversize POST /spec over H2 returns 413 while keeping the H2 connection alive.
        let big = vec![b'x'; 5000];
        let sid_413 = client
            .send_request(
                "POST",
                &auth,
                "/spec",
                &[(b"content-length", b"5000")],
                Some(&big),
            )
            .await;
        let (hdrs_413, _) = client.recv_stream(sid_413).await;
        let map_413 = h2_header_map(&hdrs_413);
        assert_eq!(map_413.get(":status").map(String::as_str), Some("413"));

        let sid_after = client
            .send_request("GET", &auth, "/baseline2?a=2&b=3", &[], None)
            .await;
        let (hdrs_after, body_after) = client.recv_stream(sid_after).await;
        assert_eq!(
            h2_header_map(&hdrs_after)
                .get(":status")
                .map(String::as_str),
            Some("200")
        );
        assert_eq!(body_after, br#"{"sum":5}"#);

        let _ = stop_tx.send(true);
    });
}

// ---------------------------------------------------------------------------
// 3. HTTP/3 module tests (inline fast path + bodyful POST + needs_headers)
// ---------------------------------------------------------------------------

#[test]
fn h3_module_inline_fast_path_head_bodyful_post_and_headers() {
    block_on(async {
        let dir = TempDir::new("h3-mod");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "h3", &["localhost"]);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let port = udp_addr.port();

        let cfg_str = format!(
            "{{\n  accessLog off\n}}\n\
             https://localhost:{port} {{\n\
               tls {} {}\n\
               responseHeader X-Site \"h3-ok\"\n\
               module /baseline2 sum\n\
               module /spec/headers header_echo\n\
               module /spec spec_body\n\
             }}\n",
            cert_path.display(),
            key_path.display()
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(caph_proxy::h3::endpoint_with_retry(
            Arc::clone(&shared),
            udp,
            port,
            stop_rx,
            caph_proxy::h3::RetryPolicy::Never,
        ));

        let client_cfg = client_tls_config(&[&cert_der], &[b"h3"], true);
        let mut client = UdpH3Client::connect(udp_addr, client_cfg, "localhost").await;
        let auth = format!("localhost:{port}");

        // 1. Inline H3 fast path GET /baseline2?a=13&b=42.
        let (hdrs, body) = client
            .request("GET", &auth, "/baseline2?a=13&b=42", &[], None)
            .await;
        assert_eq!(hdrs.get(":status").map(String::as_str), Some("200"));
        assert_eq!(
            hdrs.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(hdrs.get("x-module").map(String::as_str), Some("sum"));
        assert_eq!(hdrs.get("x-site").map(String::as_str), Some("h3-ok"));
        assert_eq!(body, br#"{"sum":55}"#);

        // 2. Inline H3 fast path HEAD (Content-Length present, zero DATA frames).
        let (hdrs, body) = client
            .request("HEAD", &auth, "/baseline2?a=13&b=42", &[], None)
            .await;
        assert_eq!(hdrs.get(":status").map(String::as_str), Some("200"));
        assert_eq!(hdrs.get("content-length").map(String::as_str), Some("10"));
        assert!(body.is_empty());

        // 3. Bodyful POST /spec over H3 (falls through to serve_request).
        let (hdrs, body) = client
            .request(
                "POST",
                &auth,
                "/spec",
                &[(b"content-length", b"10")],
                Some(b"h3-body-ok"),
            )
            .await;
        assert_eq!(hdrs.get(":status").map(String::as_str), Some("200"));
        assert_eq!(body, b"POST:h3-body-ok");

        // 4. /spec/headers (`needs_headers() == true`) over H3 falls through cleanly.
        let (hdrs, body) = client
            .request(
                "GET",
                &auth,
                "/spec/headers",
                &[(b"x-echo", b"from-h3")],
                None,
            )
            .await;
        assert_eq!(hdrs.get(":status").map(String::as_str), Some("200"));
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("echo=from-h3;count="), "{text}");

        let _ = stop_tx.send(true);
    });
}

// ---------------------------------------------------------------------------
// 4. Per-port TLS isolation (same hostname `localhost`, distinct certs per port)
// ---------------------------------------------------------------------------

#[test]
fn per_port_tls_isolates_distinct_certs_for_same_hostname_on_tcp_and_quic() {
    block_on(async {
        let dir = TempDir::new("per-port-tls");
        let (cert_a, key_a, der_a) = write_cert_pair(&dir, "port-a", &["localhost"]);
        let (cert_b, key_b, der_b) = write_cert_pair(&dir, "port-b", &["localhost"]);
        assert_ne!(der_a, der_b);

        let port_a = free_port();
        let mut port_b = free_port();
        while port_b == port_a {
            port_b = free_port();
        }
        let http_port = free_port();

        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             https://localhost:{port_a} {{\n\
               tls {} {}\n\
               reply \"port-a\"\n\
             }}\n\
             https://localhost:{port_b} {{\n\
               tls {} {}\n\
               reply \"port-b\"\n\
             }}\n",
            cert_a.display(),
            key_a.display(),
            cert_b.display(),
            key_b.display(),
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        // TCP TLS on port_a trusts ONLY cert_a (must succeed with cert_a, fail with cert_b).
        let cfg_only_a = client_tls_config(&[&der_a], &[b"http/1.1"], true);
        let cfg_only_b = client_tls_config(&[&der_b], &[b"http/1.1"], true);

        let tcp_a = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();
        let mut tls_a = caph_tls::stream::connect(
            tcp_a,
            Arc::clone(&cfg_only_a),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .expect("port A must present cert A");
        write_all(
            &mut tls_a,
            format!("GET / HTTP/1.1\r\nHost: localhost:{port_a}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        flush(&mut tls_a).await.unwrap();
        let mut buf_a = Vec::new();
        let (_, head_a, body_a) = read_h1_response(&mut tls_a, &mut buf_a, false).await;
        assert_eq!(head_a.status(), 200);
        assert_eq!(body_a, b"port-a");

        // Connecting to port_a trusting only cert_b must fail verification.
        let tcp_a_wrong = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();
        assert!(
            caph_tls::stream::connect(
                tcp_a_wrong,
                Arc::clone(&cfg_only_b),
                ServerName::try_from("localhost").unwrap(),
            )
            .await
            .is_err(),
            "port A must not serve cert B"
        );

        // TCP TLS on port_b trusts ONLY cert_b.
        let tcp_b = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
        let mut tls_b = caph_tls::stream::connect(
            tcp_b,
            Arc::clone(&cfg_only_b),
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .expect("port B must present cert B");
        write_all(
            &mut tls_b,
            format!("GET / HTTP/1.1\r\nHost: localhost:{port_b}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        flush(&mut tls_b).await.unwrap();
        let mut buf_b = Vec::new();
        let (_, head_b, body_b) = read_h1_response(&mut tls_b, &mut buf_b, false).await;
        assert_eq!(head_b.status(), 200);
        assert_eq!(body_b, b"port-b");

        // QUIC / HTTP/3 on port_a and port_b also serve their isolated certificates!
        let h3_cfg_a = client_tls_config(&[&der_a], &[b"h3"], true);
        let h3_cfg_b = client_tls_config(&[&der_b], &[b"h3"], true);
        let mut h3_a =
            UdpH3Client::connect(([127, 0, 0, 1], port_a).into(), h3_cfg_a, "localhost").await;
        assert_eq!(h3_a.peer_leaf_cert(), der_a);
        let (hdrs_a, body_h3_a) = h3_a
            .request("GET", &format!("localhost:{port_a}"), "/", &[], None)
            .await;
        assert_eq!(hdrs_a.get(":status").map(String::as_str), Some("200"));
        assert_eq!(body_h3_a, b"port-a");

        let mut h3_b =
            UdpH3Client::connect(([127, 0, 0, 1], port_b).into(), h3_cfg_b, "localhost").await;
        assert_eq!(h3_b.peer_leaf_cert(), der_b);
        let (hdrs_b, body_h3_b) = h3_b
            .request("GET", &format!("localhost:{port_b}"), "/", &[], None)
            .await;
        assert_eq!(hdrs_b.get(":status").map(String::as_str), Some("200"));
        assert_eq!(body_h3_b, b"port-b");

        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 5. Live on-disk TLS cert hot-reload via `watch_tls_files`
// ---------------------------------------------------------------------------

#[test]
fn watch_tls_files_hot_reloads_on_disk_cert_with_zero_errors_under_concurrency() {
    block_on(async {
        let dir = TempDir::new("tls-watch");
        let (cert_path, key_path, der_v1) = write_cert_pair(&dir, "live", &["localhost"]);
        let port = free_port();
        let http_port = free_port();
        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             https://localhost:{port} {{\n\
               tls {} {}\n\
               module /baseline2 sum\n\
             }}\n",
            cert_path.display(),
            key_path.display()
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        let watcher = tokio::spawn(watch_tls_files(Arc::clone(&shared), Heartbeat::detached()));

        // Helper: complete a TLS handshake under `cfg` and return the HTTP response body.
        let fetch_body = |cfg: Arc<ClientConfig>, port: u16| async move {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            let mut tls =
                caph_tls::stream::connect(tcp, cfg, ServerName::try_from("localhost").unwrap())
                    .await?;
            write_all(
                &mut tls,
                format!(
                    "GET /baseline2?a=10&b=20 HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
            flush(&mut tls).await?;
            let mut buf = Vec::new();
            let (_, head, body) = read_h1_response(&mut tls, &mut buf, false).await;
            assert_eq!(head.status(), 200);
            Ok::<Vec<u8>, std::io::Error>(body)
        };

        // 1. Confirm cert_v1 is served initially.
        let cfg_v1 = client_tls_config(&[&der_v1], &[b"http/1.1"], true);
        let body = fetch_body(Arc::clone(&cfg_v1), port).await.unwrap();
        assert_eq!(body, br#"{"sum":30}"#);

        // 2. Write a corrupt/partial cert file; watcher must keep serving cert_v1 and retry later.
        let bad_tmp = dir.0.join("bad.cert.pem");
        std::fs::write(&bad_tmp, b"-----BEGIN CERTIFICATE-----\ntruncated").unwrap();
        std::fs::rename(&bad_tmp, &cert_path).unwrap();
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let body_after_bad = fetch_body(Arc::clone(&cfg_v1), port)
            .await
            .expect("corrupt cert file must leave live cert_v1 untouched");
        assert_eq!(body_after_bad, br#"{"sum":30}"#);

        // 3. Prepare valid cert_v2 and swap atomically while 30 concurrent requests run across it.
        let issued_v2 =
            selfsigned::generate(&["localhost"], Duration::from_secs(7200), &[]).unwrap();
        let der_v2 = issued_v2.cert_der.clone();
        assert_ne!(der_v1, der_v2);
        let tmp_cert = dir.0.join("v2.cert.pem");
        let tmp_key = dir.0.join("v2.key.pem");
        std::fs::write(&tmp_cert, pem("CERTIFICATE", &issued_v2.cert_der)).unwrap();
        std::fs::write(&tmp_key, pem("PRIVATE KEY", &issued_v2.key_pkcs8)).unwrap();

        let cfg_v2_only = client_tls_config(&[&der_v2], &[b"http/1.1"], true);
        let cfg_both = client_tls_config(&[&der_v1, &der_v2], &[b"http/1.1"], true);
        let mut tasks = Vec::with_capacity(30);
        for i in 0..30usize {
            let cfg = Arc::clone(&cfg_both);
            tasks.push(tokio::spawn(async move {
                // Stagger requests across the swap window.
                tokio::time::sleep(Duration::from_millis((i as u64) * 50)).await;
                let body = fetch_body(cfg, port).await.unwrap();
                assert_eq!(body, br#"{"sum":30}"#);
            }));
        }

        // Swap cert + key into place while requests are actively firing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::fs::rename(&tmp_cert, &cert_path).unwrap();
        std::fs::rename(&tmp_key, &key_path).unwrap();

        // Wait for cert_v2 to go live (verified cryptographically by trusting ONLY cert_v2).
        let swap_deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_v2 = false;
        while Instant::now() < swap_deadline {
            if let Ok(body) = fetch_body(Arc::clone(&cfg_v2_only), port).await {
                assert_eq!(body, br#"{"sum":30}"#);
                saw_v2 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(saw_v2, "watch_tls_files must serve new cert within 3s");

        // A fresh client trusting ONLY cert_v1 (no cached TLS 1.3 resumption
        // ticket) must now fail because the server presents cert_v2.
        let cfg_v1_fresh = client_tls_config(&[&der_v1], &[b"http/1.1"], true);
        assert!(
            fetch_body(cfg_v1_fresh, port).await.is_err(),
            "fresh handshake trusting only cert_v1 must fail after rotation to cert_v2"
        );
        // Meanwhile, `cfg_v1` (which cached a TLS 1.3 session ticket before
        // rotation) still resumes cleanly across the live cert swap because
        // `PortTls` persists its `ServerConfig` and shared ticketer!
        let resumed_body = fetch_body(Arc::clone(&cfg_v1), port)
            .await
            .expect("TLS 1.3 session ticket must remain valid across live cert swap");
        assert_eq!(resumed_body, br#"{"sum":30}"#);

        // All 30 concurrent requests must have completed with 0 errors.
        for t in tasks {
            t.await.unwrap();
        }

        // Shutdown cancels `watch_tls_files` promptly.
        shared.begin_shutdown();
        tokio::time::timeout(Duration::from_secs(1), watcher)
            .await
            .expect("watch_tls_files must exit on shutdown")
            .unwrap();
        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 6. No-SNI TLS handshake with `fallback` vs without `fallback`
// ---------------------------------------------------------------------------

#[test]
fn no_sni_tls_handshake_accepted_with_fallback_and_rejected_without() {
    block_on(async {
        let dir = TempDir::new("no-sni-fallback");
        let (cert_fb, key_fb, der_fb) = write_cert_pair(&dir, "fb", &["localhost"]);
        let (cert_strict, key_strict, der_strict) = write_cert_pair(&dir, "strict", &["localhost"]);

        let port_fb = free_port();
        let mut port_strict = free_port();
        while port_strict == port_fb {
            port_strict = free_port();
        }
        let http_port = free_port();

        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             https://localhost:{port_fb} {{\n\
               tls {} {} fallback\n\
               module /baseline2 sum\n\
             }}\n\
             https://localhost:{port_strict} {{\n\
               tls {} {}\n\
               module /baseline2 sum\n\
             }}\n",
            cert_fb.display(),
            key_fb.display(),
            cert_strict.display(),
            key_strict.display(),
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        // 1. Port WITH `fallback`: no-SNI client connects and routes cleanly by Host (no false 421!).
        let no_sni_fb_cfg = client_tls_config(&[&der_fb], &[b"http/1.1"], false);
        let tcp = TcpStream::connect(("127.0.0.1", port_fb)).await.unwrap();
        let mut tls = caph_tls::stream::connect(
            tcp,
            no_sni_fb_cfg,
            ServerName::try_from("localhost").unwrap(),
        )
        .await
        .expect("no-SNI handshake must succeed with fallback");
        let mut buf = Vec::new();
        // Fast path request without SNI:
        write_all(
            &mut tls,
            format!("GET /baseline2?a=7&b=8 HTTP/1.1\r\nHost: localhost:{port_fb}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        flush(&mut tls).await.unwrap();
        let (_, head1, body1) = read_h1_response(&mut tls, &mut buf, false).await;
        assert_eq!(head1.status(), 200);
        assert_eq!(body1, br#"{"sum":15}"#);

        // Slow path request without SNI (non-canonical path): still routes cleanly without false 421!
        write_all(
            &mut tls,
            format!(
                "GET /x/../baseline2?a=3&b=4 HTTP/1.1\r\nHost: localhost:{port_fb}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        flush(&mut tls).await.unwrap();
        let (_, head2, body2) = read_h1_response(&mut tls, &mut buf, false).await;
        assert_eq!(head2.status(), 200);
        assert_eq!(body2, br#"{"sum":7}"#);

        // Unknown SNI is STILL rejected even when `fallback` is set!
        let unknown_sni_cfg = client_tls_config(&[&der_fb], &[b"http/1.1"], true);
        let tcp_unknown = TcpStream::connect(("127.0.0.1", port_fb)).await.unwrap();
        assert!(
            caph_tls::stream::connect(
                tcp_unknown,
                unknown_sni_cfg,
                ServerName::try_from("unknown.test").unwrap(),
            )
            .await
            .is_err(),
            "unknown SNI must still fail handshake even with fallback"
        );

        // 2. Port WITHOUT `fallback`: no-SNI handshake is rejected!
        let no_sni_strict_cfg = client_tls_config(&[&der_strict], &[b"http/1.1"], false);
        let tcp_strict = TcpStream::connect(("127.0.0.1", port_strict))
            .await
            .unwrap();
        assert!(
            caph_tls::stream::connect(
                tcp_strict,
                no_sni_strict_cfg,
                ServerName::try_from("localhost").unwrap(),
            )
            .await
            .is_err(),
            "no-SNI handshake must fail when fallback is not set"
        );

        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 7. Unregistered module name fails config load AND reload cleanly
// ---------------------------------------------------------------------------

#[test]
fn unregistered_module_name_fails_load_and_reload_without_disrupting_live_config() {
    let valid_cfg = caph_config::load_str(
        "Caphfile",
        "http://localhost:8080 {\n  module /sum sum\n}\n",
        &|_| None,
    )
    .unwrap();
    let unknown_cfg = caph_config::load_str(
        "Caphfile",
        "http://localhost:8080 {\n  module /missing nonexistent_handler\n}\n",
        &|_| None,
    )
    .unwrap();

    // Load fails with an empty registry.
    let err = Shared::new(valid_cfg)
        .err()
        .expect("empty registry must reject unknown module");
    assert!(err.contains("sum"), "unexpected error: {err}");

    // Load fails when naming an unregistered module.
    let err = Shared::new_with_modules(unknown_cfg, standard_registry())
        .err()
        .expect("unregistered module must fail startup");
    assert!(
        err.contains("nonexistent_handler"),
        "unexpected error: {err}"
    );

    // Reload with an unregistered module fails cleanly and leaves live generation intact.
    let good_cfg = caph_config::load_str(
        "Caphfile",
        "http://localhost:8080 {\n  module /sum sum\n}\n",
        &|_| None,
    )
    .unwrap();
    let shared = Shared::new_with_modules(good_cfg, standard_registry()).unwrap();
    assert_eq!(shared.generation(), 1);

    let bad_reload = caph_config::load_str(
        "Caphfile",
        "http://localhost:8080 {\n  module /oops ghost_mod\n}\n",
        &|_| None,
    )
    .unwrap();
    let reload_err = shared
        .reload(bad_reload)
        .expect_err("reload with unregistered module must fail");
    assert!(
        reload_err.contains("ghost_mod"),
        "unexpected reload error: {reload_err}"
    );
    assert_eq!(shared.generation(), 1);
    assert!(shared.current().module(0, 0).is_some());
}

// ---------------------------------------------------------------------------
// 8. H2 inline panic isolation + tight flow-control window executes handle ONCE
// ---------------------------------------------------------------------------

struct PanicInlineModule;

impl Module for PanicInlineModule {
    fn needs_headers(&self) -> bool {
        false
    }

    fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.set_status(200);
        resp.set_content_type(b"text/plain");
        resp.push_header(b"X-Tainted", b"must-never-leak");
        resp.set_body(b"TAINTED_SCRATCH_BYTES");
        panic!("boom-inline-module");
    }
}

struct CountedBodyModule {
    calls: Arc<AtomicUsize>,
    payload: Vec<u8>,
}

impl Module for CountedBodyModule {
    fn needs_headers(&self) -> bool {
        false
    }

    fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        resp.set_status(200);
        resp.set_content_type(b"application/octet-stream");
        resp.push_header(b"X-Counted", b"yes");
        resp.set_body(&self.payload);
    }
}

#[test]
fn h2_inline_panic_isolation_and_tight_window_executes_module_once() {
    block_on(async {
        let dir = TempDir::new("h2-review-fixes");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "h2", &["localhost"]);
        let port = free_port();
        let cfg_str = format!(
            "{{\n  accessLog off\n}}\n\
             https://localhost:{port} {{\n\
               tls {} {}\n\
               responseHeader X-Site \"h2-panic-ok\"\n\
               module /panic panic_mod\n\
               module /counted counted_4k\n\
               module /baseline2 sum\n\
             }}\n",
            cert_path.display(),
            key_path.display()
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..4096usize).map(|i| b'a' + (i % 26) as u8).collect();
        let mut reg = ModuleRegistry::new();
        reg.register("panic_mod", Arc::new(PanicInlineModule));
        reg.register(
            "counted_4k",
            Arc::new(CountedBodyModule {
                calls: Arc::clone(&calls),
                payload: payload.clone(),
            }),
        );
        reg.register("sum", Arc::new(SumModule));

        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, reg).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(accept_loop(
            Arc::clone(&shared),
            listener,
            port,
            true,
            stop_rx,
        ));

        let client_cfg = client_tls_config(&[&cert_der], &[b"h2"], true);
        let auth = format!("localhost:{port}");

        // Part A: Inline panicking module isolates to stream 1 (returns 500),
        // drops tainted scratch, records Blame::Ours anomaly, and leaves the H2
        // connection healthy for subsequent streams.
        let mut client = H2Client::connect(addr, Arc::clone(&client_cfg), "localhost").await;
        let sid_panic = client.send_request("GET", &auth, "/panic", &[], None).await;
        let (hdrs_panic, _) = client.recv_stream(sid_panic).await;
        let map_panic = h2_header_map(&hdrs_panic);
        assert_eq!(map_panic.get(":status").map(String::as_str), Some("500"));
        assert_eq!(
            map_panic.get("x-site").map(String::as_str),
            Some("h2-panic-ok")
        );
        assert!(!map_panic.contains_key("x-tainted"));

        assert!(
            caph_obs::trace::anomalies()
                .iter()
                .any(|a| a.signature == "module: handler panicked"),
            "panicking inline H2 module must record Blame::Ours anomaly"
        );

        let sid_ok = client
            .send_request("GET", &auth, "/baseline2?a=10&b=25", &[], None)
            .await;
        let (hdrs_ok, body_ok) = client.recv_stream(sid_ok).await;
        let map_ok = h2_header_map(&hdrs_ok);
        assert_eq!(map_ok.get(":status").map(String::as_str), Some("200"));
        assert!(!map_ok.contains_key("x-tainted"));
        assert_eq!(body_ok, br#"{"sum":35}"#);

        // Part B: Tight peer INITIAL_WINDOW_SIZE (16 bytes vs 4096-byte response)
        // forces `send_preencoded_inline` to decline into `queue_preencoded`,
        // delivering the complete body while executing `Module::handle` EXACTLY ONCE!
        let mut tight =
            H2Client::connect_with_window(addr, Arc::clone(&client_cfg), "localhost", 16, None)
                .await;
        let sid_counted = tight
            .send_request("GET", &auth, "/counted", &[], None)
            .await;

        // Pump frames while feeding small WINDOW_UPDATE increments until END_STREAM.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut received_headers = None;
        let mut received_body = Vec::new();
        let mut done = false;
        while !done {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!left.is_zero(), "timed out draining tight-window H2 stream");
            let n = tokio::time::timeout(left, read_buf(&mut tight.tls, &mut tight.rx))
                .await
                .expect("tight H2 read timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF on tight-window H2 stream");
            while tight.rx.len() >= frame::HEADER_LEN {
                let hdr =
                    frame::FrameHeader::parse(tight.rx[..frame::HEADER_LEN].try_into().unwrap());
                let end = frame::HEADER_LEN + hdr.length as usize;
                if end > tight.rx.len() {
                    break;
                }
                let frame_payload = tight.rx[frame::HEADER_LEN..end].to_vec();
                tight.rx.drain(..end);
                match hdr.kind {
                    frame::SETTINGS if !hdr.has(frame::ACK) => {
                        let mut ack = Vec::new();
                        frame::settings_ack(&mut ack);
                        write_all(&mut tight.tls, &ack).await.unwrap();
                        flush(&mut tight.tls).await.unwrap();
                    }
                    frame::HEADERS if hdr.stream == sid_counted => {
                        let mut list = FieldList::default();
                        tight
                            .dec
                            .decode(&frame_payload, 64 * 1024, &mut list)
                            .unwrap();
                        received_headers = Some(
                            list.iter()
                                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                                .collect::<Vec<_>>(),
                        );
                        if hdr.has(frame::END_STREAM) {
                            done = true;
                        }
                    }
                    frame::DATA if hdr.stream == sid_counted => {
                        let chunk_len = frame_payload.len() as u32;
                        received_body.extend_from_slice(&frame_payload);
                        if hdr.has(frame::END_STREAM) {
                            done = true;
                        } else if chunk_len > 0 {
                            tight.send_window_update(0, 512).await;
                            tight.send_window_update(sid_counted, 512).await;
                        }
                    }
                    _ => {}
                }
            }
        }
        let hdr_map = h2_header_map(&received_headers.expect("headers"));
        assert_eq!(hdr_map.get(":status").map(String::as_str), Some("200"));
        assert_eq!(hdr_map.get("x-counted").map(String::as_str), Some("yes"));
        assert_eq!(received_body, payload);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "Module::handle must execute EXACTLY ONCE under tight H2 flow-control window"
        );

        let _ = stop_tx.send(true);
    });
}

// ---------------------------------------------------------------------------
// 9. H3 inline panic isolation + large response (> SEND_BUFFER) once + field limit
// ---------------------------------------------------------------------------

#[test]
fn h3_inline_panic_isolation_large_body_once_and_field_section_limit() {
    block_on(async {
        let dir = TempDir::new("h3-review-fixes");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "h3", &["localhost"]);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let port = udp_addr.port();

        let cfg_str = format!(
            "{{\n  accessLog off\n}}\n\
             https://localhost:{port} {{\n\
               tls {} {}\n\
               responseHeader X-Site \"h3-panic-ok\"\n\
               module /panic panic_mod\n\
               module /large counted_large\n\
               module /hdr counted_hdr\n\
               module /baseline2 sum\n\
             }}\n",
            cert_path.display(),
            key_path.display()
        );
        let large_calls = Arc::new(AtomicUsize::new(0));
        let large_payload: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 251) as u8).collect();
        let hdr_calls = Arc::new(AtomicUsize::new(0));
        let mut reg = ModuleRegistry::new();
        reg.register("panic_mod", Arc::new(PanicInlineModule));
        reg.register(
            "counted_large",
            Arc::new(CountedBodyModule {
                calls: Arc::clone(&large_calls),
                payload: large_payload.clone(),
            }),
        );
        reg.register(
            "counted_hdr",
            Arc::new(CountedBodyModule {
                calls: Arc::clone(&hdr_calls),
                payload: b"small".to_vec(),
            }),
        );
        reg.register("sum", Arc::new(SumModule));

        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, reg).unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(caph_proxy::h3::endpoint_with_retry(
            Arc::clone(&shared),
            udp,
            port,
            stop_rx,
            caph_proxy::h3::RetryPolicy::Never,
        ));

        let client_cfg = client_tls_config(&[&cert_der], &[b"h3"], true);
        let auth = format!("localhost:{port}");

        // Part A: Inline panicking module isolates to stream 0 (500), leaves QUIC
        // connection + reactor intact, and drops tainted scratch buffer.
        let mut client = UdpH3Client::connect(udp_addr, Arc::clone(&client_cfg), "localhost").await;
        let (hdrs_panic, _) = client.request("GET", &auth, "/panic", &[], None).await;
        assert_eq!(hdrs_panic.get(":status").map(String::as_str), Some("500"));
        assert_eq!(
            hdrs_panic.get("x-site").map(String::as_str),
            Some("h3-panic-ok")
        );
        assert!(!hdrs_panic.contains_key("x-tainted"));

        let (hdrs_ok, body_ok) = client
            .request("GET", &auth, "/baseline2?a=4&b=5", &[], None)
            .await;
        assert_eq!(hdrs_ok.get(":status").map(String::as_str), Some("200"));
        assert!(!hdrs_ok.contains_key("x-tainted"));
        assert_eq!(body_ok, br#"{"sum":9}"#);

        // Part B: Large 320 KiB body (> 256 KiB SEND_BUFFER) queues directly onto
        // `outgoing` and executes `Module::handle` EXACTLY ONCE.
        let (hdrs_large, body_large) = client.request("GET", &auth, "/large", &[], None).await;
        assert_eq!(hdrs_large.get(":status").map(String::as_str), Some("200"));
        assert_eq!(hdrs_large.get("x-counted").map(String::as_str), Some("yes"));
        assert_eq!(body_large.len(), large_payload.len());
        assert_eq!(body_large, large_payload);
        assert_eq!(
            large_calls.load(Ordering::SeqCst),
            1,
            "H3 large module response (> SEND_BUFFER) must execute handle EXACTLY ONCE"
        );

        // Part C: Tiny peer SETTINGS_MAX_FIELD_SECTION_SIZE resets the stream cleanly
        // without re-running `Module::handle` via `Event::Request`.
        let mut tiny_hdr_client = UdpH3Client::connect_with_settings(
            udp_addr,
            Arc::clone(&client_cfg),
            "localhost",
            &[(caph_http::h3::setting::MAX_FIELD_SECTION_SIZE, 32)],
        )
        .await;
        // Let server process client's SETTINGS before sending the request.
        for _ in 0..3 {
            tiny_hdr_client.pump_once(Duration::from_millis(15)).await;
        }
        let reset_code = tiny_hdr_client
            .request_expect_reset("GET", &auth, "/hdr")
            .await;
        assert_eq!(reset_code, caph_http::h3::code::INTERNAL_ERROR);
        assert_eq!(
            hdr_calls.load(Ordering::SeqCst),
            1,
            "H3 oversized field section must reset stream without executing handle twice"
        );
        let large_reset_code = tiny_hdr_client
            .request_expect_reset("GET", &auth, "/large")
            .await;
        assert_eq!(large_reset_code, caph_http::h3::code::INTERNAL_ERROR);
        assert_eq!(
            large_calls.load(Ordering::SeqCst),
            2,
            "H3 headers-first oversized field section on large body must reset cleanly once"
        );

        let _ = stop_tx.send(true);
    });
}

// ---------------------------------------------------------------------------
// 10. No-SNI fallback 421 enforcement & shared-PEM coalescing (H1, H2, H3)
// ---------------------------------------------------------------------------

#[test]
fn no_sni_fallback_enforces_421_and_allows_shared_pem_coalescing_across_h1_h2_h3() {
    block_on(async {
        let dir = TempDir::new("no-sni-421");
        // Cert A covers BOTH `site-a.test` and `site-c.test` (shared PEM file).
        let (cert_a, key_a, der_a) =
            write_cert_pair(&dir, "shared-ac", &["site-a.test", "site-c.test"]);
        // Cert B covers `site-b.test` (distinct certificate on the SAME port).
        let (cert_b, key_b, der_b) = write_cert_pair(&dir, "only-b", &["site-b.test"]);
        assert_ne!(der_a, der_b);

        let tls_port = free_port();
        let http_port = free_port();
        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             https://site-a.test:{tls_port} {{\n\
               tls {} {} fallback\n\
               reply \"from-a\"\n\
             }}\n\
             https://site-c.test:{tls_port} {{\n\
               tls {} {}\n\
               reply \"from-c\"\n\
             }}\n\
             https://site-b.test:{tls_port} {{\n\
               tls {} {}\n\
               reply \"from-b\"\n\
             }}\n",
            cert_a.display(),
            key_a.display(),
            cert_a.display(),
            key_a.display(),
            cert_b.display(),
            key_b.display(),
        );
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let addr: SocketAddr = ([127, 0, 0, 1], tls_port).into();

        // 1. No-SNI HTTP/1.1 connection gets fallback Cert A:
        //    site-a.test -> 200, site-c.test (same cert DER!) -> 200, site-b.test (Cert B!) -> 421.
        let no_sni_h1 = client_tls_config(&[&der_a], &[b"http/1.1"], false);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls =
            caph_tls::stream::connect(tcp, no_sni_h1, ServerName::try_from("site-a.test").unwrap())
                .await
                .expect("no-SNI H1 handshake must succeed with fallback");
        let mut buf = Vec::new();
        for (host, want_status, want_body) in [
            ("site-a.test", 200u16, Some(b"from-a".as_slice())),
            ("site-c.test", 200u16, Some(b"from-c".as_slice())),
            ("site-b.test", 421u16, None),
        ] {
            write_all(
                &mut tls,
                format!("GET / HTTP/1.1\r\nHost: {host}:{tls_port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            flush(&mut tls).await.unwrap();
            let (_, head, body) = read_h1_response(&mut tls, &mut buf, false).await;
            assert_eq!(head.status(), want_status, "H1 no-SNI Host={host}");
            if let Some(expected) = want_body {
                assert_eq!(body, expected);
            }
        }

        // 2. No-SNI HTTP/2 connection gets fallback Cert A:
        //    site-a.test -> 200, site-c.test -> 200, site-b.test -> 421.
        let no_sni_h2 = client_tls_config(&[&der_a], &[b"h2"], false);
        let mut h2_no_sni = H2Client::connect(addr, no_sni_h2, "site-a.test").await;
        for (host, want_status, want_body) in [
            ("site-a.test", "200", Some(b"from-a".as_slice())),
            ("site-c.test", "200", Some(b"from-c".as_slice())),
            ("site-b.test", "421", None),
        ] {
            let sid = h2_no_sni
                .send_request("GET", &format!("{host}:{tls_port}"), "/", &[], None)
                .await;
            let (hdrs, body) = h2_no_sni.recv_stream(sid).await;
            assert_eq!(
                h2_header_map(&hdrs).get(":status").map(String::as_str),
                Some(want_status),
                "H2 no-SNI authority={host}"
            );
            if let Some(expected) = want_body {
                assert_eq!(body, expected);
            }
        }

        // 3. SNI HTTP/2 coalescing across two sites sharing one PEM file succeeds
        //    (SNI = site-a.test, authority = site-c.test -> 200; site-b.test -> 421).
        let sni_h2 = client_tls_config(&[&der_a], &[b"h2"], true);
        let mut h2_sni = H2Client::connect(addr, sni_h2, "site-a.test").await;
        let sid_c = h2_sni
            .send_request("GET", &format!("site-c.test:{tls_port}"), "/", &[], None)
            .await;
        let (hdrs_c, body_c) = h2_sni.recv_stream(sid_c).await;
        assert_eq!(
            h2_header_map(&hdrs_c).get(":status").map(String::as_str),
            Some("200")
        );
        assert_eq!(body_c, b"from-c");

        let sid_b = h2_sni
            .send_request("GET", &format!("site-b.test:{tls_port}"), "/", &[], None)
            .await;
        let (hdrs_b, _) = h2_sni.recv_stream(sid_b).await;
        assert_eq!(
            h2_header_map(&hdrs_b).get(":status").map(String::as_str),
            Some("421")
        );

        // 4. No-SNI HTTP/3 (QUIC) connection gets fallback Cert A:
        //    site-a.test -> 200, site-c.test -> 200, site-b.test -> 421.
        let no_sni_h3 = client_tls_config(&[&der_a], &[b"h3"], false);
        let mut h3_no_sni = UdpH3Client::connect(addr, no_sni_h3, "site-a.test").await;
        assert_eq!(h3_no_sni.peer_leaf_cert(), der_a);
        for (host, want_status, want_body) in [
            ("site-a.test", "200", Some(b"from-a".as_slice())),
            ("site-c.test", "200", Some(b"from-c".as_slice())),
            ("site-b.test", "421", None),
        ] {
            let (hdrs, body) = h3_no_sni
                .request("GET", &format!("{host}:{tls_port}"), "/", &[], None)
                .await;
            assert_eq!(
                hdrs.get(":status").map(String::as_str),
                Some(want_status),
                "H3 no-SNI authority={host}"
            );
            if let Some(expected) = want_body {
                assert_eq!(body, expected);
            }
        }

        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 11. 205 Reset Content, whitespace Content-Type, vectored large H1, & encode
// ---------------------------------------------------------------------------

struct EdgeSemanticsModule;

impl Module for EdgeSemanticsModule {
    fn needs_headers(&self) -> bool {
        false
    }

    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        match req.path {
            b"/reset" => {
                resp.set_status(205);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"205-body-must-never-appear-on-wire");
            }
            b"/blank-ct" => {
                resp.set_status(200);
                resp.set_content_type(b"   \t  ");
                resp.push_header(b"Date", b"Thu, 01 Jan 1970 00:00:00 GMT");
                resp.push_header(b"Content-Type", b"text/spoofed");
                resp.set_body(b"ok");
            }
            b"/big-h1" => {
                resp.set_status(200);
                resp.set_content_type(b"application/octet-stream");
                resp.body_mut().resize(96 * 1024, b'Z');
            }
            b"/pre-gzip" => {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.push_header(b"Content-Encoding", b"gzip");
                resp.push_header(b"ETag", b"\"pre-gz\"");
                resp.set_body(b"already-encoded-payload-repeated-repeated-repeated-repeated");
            }
            b"/no-transform" => {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.push_header(b"Cache-Control", b"public, no-transform");
                resp.push_header(b"ETag", b"\"no-tx\"");
                resp.set_body(b"untransformed-payload-repeated-repeated-repeated-repeated");
            }
            b"/compress-me" => {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.push_header(b"ETag", b"\"strong-etag\"");
                let text = "compressible-module-body-".repeat(16);
                resp.set_body(text.as_bytes());
            }
            _ => {
                resp.set_status(404);
            }
        }
    }
}

#[test]
fn reset_content_205_whitespace_ct_large_h1_and_local_compression_end_to_end() {
    block_on(async {
        let dir = TempDir::new("edge-semantics");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "edge", &["localhost"]);
        let plain_port = free_port();
        let enc_port = free_port();
        let tls_port = free_port();
        let http_port = free_port();

        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             http://localhost:{plain_port} {{\n\
               module /* edge\n\
             }}\n\
             http://localhost:{enc_port} {{\n\
               encode gzip {{\n\
                 minimumSize 16\n\
               }}\n\
               module /* edge\n\
             }}\n\
             https://localhost:{tls_port} {{\n\
               tls {} {}\n\
               module /* edge\n\
             }}\n",
            cert_path.display(),
            key_path.display(),
        );
        let mut reg = ModuleRegistry::new();
        reg.register("edge", Arc::new(EdgeSemanticsModule));
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, reg).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        // 1. H1 fast path: 205 suppresses body + emits CL: 0; blank CT emits no CT;
        //    96 KiB vectored body arrives intact on persistent keep-alive connection.
        let mut s_plain = TcpStream::connect(("127.0.0.1", plain_port)).await.unwrap();
        let mut buf = Vec::new();
        write_all(
            &mut s_plain,
            format!("GET /reset HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw_205, head_205, body_205) = read_h1_response(&mut s_plain, &mut buf, false).await;
        assert!(raw_205.windows(6).any(|w| w == b"date: "));
        assert_eq!(head_205.status(), 205);
        assert_eq!(head_205.content_length(), Some(0));
        assert!(body_205.is_empty());

        write_all(
            &mut s_plain,
            format!("GET /blank-ct HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw_ct, head_ct, body_ct) = read_h1_response(&mut s_plain, &mut buf, false).await;
        assert_eq!(head_ct.status(), 200);
        assert_eq!(head_ct.header(b"content-type"), None);
        assert_eq!(
            raw_ct
                .windows(7)
                .filter(|w| w.eq_ignore_ascii_case(b"\r\ndate:"))
                .count(),
            1
        );
        assert_eq!(body_ct, b"ok");

        write_all(
            &mut s_plain,
            format!("GET /big-h1 HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw_big, head_big, body_big) = read_h1_response(&mut s_plain, &mut buf, false).await;
        assert!(raw_big.windows(6).any(|w| w == b"date: "));
        assert_eq!(head_big.status(), 200);
        assert_eq!(body_big.len(), 96 * 1024);
        assert!(body_big.iter().all(|&b| b == b'Z'));

        // Follow-up request proves keep-alive remained synchronized after 96 KiB vectored write.
        write_all(
            &mut s_plain,
            format!(
                "GET /blank-ct HTTP/1.1\r\nHost: localhost:{plain_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_after, body_after) = read_h1_response(&mut s_plain, &mut buf, false).await;
        assert_eq!(head_after.status(), 200);
        assert_eq!(body_after, b"ok");

        // 2. H1 slow path (`encode gzip` enabled): 205 suppressed, pre-gzip NOT
        //    double-compressed, no-transform NOT compressed, plain response compressed
        //    with weakened ETag.
        let mut s_enc = TcpStream::connect(("127.0.0.1", enc_port)).await.unwrap();
        let mut buf_enc = Vec::new();
        write_all(
            &mut s_enc,
            format!(
                "GET /reset HTTP/1.1\r\nHost: localhost:{enc_port}\r\nAccept-Encoding: gzip\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_e205, body_e205) = read_h1_response(&mut s_enc, &mut buf_enc, false).await;
        assert_eq!(head_e205.status(), 205);
        assert_eq!(head_e205.content_length(), Some(0));
        assert_eq!(head_e205.header(b"content-encoding"), None);
        assert!(body_e205.is_empty());

        write_all(
            &mut s_enc,
            format!(
                "GET /pre-gzip HTTP/1.1\r\nHost: localhost:{enc_port}\r\nAccept-Encoding: gzip\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_pre, body_pre) = read_h1_response(&mut s_enc, &mut buf_enc, false).await;
        assert_eq!(head_pre.status(), 200);
        assert_eq!(head_pre.header(b"content-encoding"), Some(&b"gzip"[..]));
        assert_eq!(head_pre.header(b"etag"), Some(&b"\"pre-gz\""[..]));
        assert_eq!(
            body_pre,
            b"already-encoded-payload-repeated-repeated-repeated-repeated"
        );

        write_all(
            &mut s_enc,
            format!(
                "GET /no-transform HTTP/1.1\r\nHost: localhost:{enc_port}\r\nAccept-Encoding: gzip\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_nt, body_nt) = read_h1_response(&mut s_enc, &mut buf_enc, false).await;
        assert_eq!(head_nt.status(), 200);
        assert_eq!(head_nt.header(b"content-encoding"), None);
        assert_eq!(head_nt.header(b"etag"), Some(&b"\"no-tx\""[..]));
        assert_eq!(
            body_nt,
            b"untransformed-payload-repeated-repeated-repeated-repeated"
        );

        write_all(
            &mut s_enc,
            format!(
                "GET /compress-me HTTP/1.1\r\nHost: localhost:{enc_port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_cmp, body_cmp) = read_h1_response(&mut s_enc, &mut buf_enc, false).await;
        assert_eq!(head_cmp.status(), 200);
        assert_eq!(head_cmp.header(b"content-encoding"), Some(&b"gzip"[..]));
        assert_eq!(head_cmp.header(b"etag"), Some(&b"W/\"strong-etag\""[..]));
        assert!(body_cmp.starts_with(&[0x1f, 0x8b]), "expected gzip stream");

        // 3. H2 inline fast path: 205 suppresses body + CL: 0; blank CT omitted.
        let tls_addr: SocketAddr = ([127, 0, 0, 1], tls_port).into();
        let auth = format!("localhost:{tls_port}");
        let mut h2 = H2Client::connect(
            tls_addr,
            client_tls_config(&[&cert_der], &[b"h2"], true),
            "localhost",
        )
        .await;
        let sid_205 = h2.send_request("GET", &auth, "/reset", &[], None).await;
        let (hdrs_h2_205, body_h2_205) = h2.recv_stream(sid_205).await;
        let map_h2_205 = h2_header_map(&hdrs_h2_205);
        assert_eq!(map_h2_205.get(":status").map(String::as_str), Some("205"));
        assert_eq!(
            map_h2_205.get("content-length").map(String::as_str),
            Some("0")
        );
        assert!(body_h2_205.is_empty());

        let sid_ct = h2.send_request("GET", &auth, "/blank-ct", &[], None).await;
        let (hdrs_h2_ct, body_h2_ct) = h2.recv_stream(sid_ct).await;
        let map_h2_ct = h2_header_map(&hdrs_h2_ct);
        assert_eq!(map_h2_ct.get(":status").map(String::as_str), Some("200"));
        assert!(!map_h2_ct.contains_key("content-type"));
        assert_eq!(body_h2_ct, b"ok");

        // 4. H3 inline fast path: 205 suppresses body + CL: 0; blank CT omitted.
        let mut h3 = UdpH3Client::connect(
            tls_addr,
            client_tls_config(&[&cert_der], &[b"h3"], true),
            "localhost",
        )
        .await;
        let (hdrs_h3_205, body_h3_205) = h3.request("GET", &auth, "/reset", &[], None).await;
        assert_eq!(hdrs_h3_205.get(":status").map(String::as_str), Some("205"));
        assert_eq!(
            hdrs_h3_205.get("content-length").map(String::as_str),
            Some("0")
        );
        assert!(body_h3_205.is_empty());

        let (hdrs_h3_ct, body_h3_ct) = h3.request("GET", &auth, "/blank-ct", &[], None).await;
        assert_eq!(hdrs_h3_ct.get(":status").map(String::as_str), Some("200"));
        assert!(!hdrs_h3_ct.contains_key("content-type"));
        assert_eq!(body_h3_ct, b"ok");

        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 12. R1: Live cert rotation under open no-SNI fallback + 421 on module/files
// ---------------------------------------------------------------------------

#[test]
fn live_cert_rotation_preserves_open_no_sni_fallback_and_enforces_421_on_module_and_files() {
    block_on(async {
        let dir = TempDir::new("no-sni-rot-421");
        let files_root = dir.0.join("www");
        std::fs::create_dir_all(files_root.join("files")).unwrap();
        std::fs::write(files_root.join("files/hello.txt"), b"static-file-ok").unwrap();

        let (cert_a, key_a, der_a_v1) =
            write_cert_pair(&dir, "rot-ac", &["site-a.test", "site-c.test"]);
        let (cert_b, key_b, der_b) = write_cert_pair(&dir, "rot-b", &["site-b.test"]);
        assert_ne!(der_a_v1, der_b);

        let tls_port = free_port();
        let http_port = free_port();
        let make_cfg = |include_site_d: bool| {
            let mut cfg = format!(
                "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
                 https://site-a.test:{tls_port} {{\n\
                   tls {} {} fallback\n\
                   module /sum sum\n\
                   serveFiles /files/* {}\n\
                 }}\n\
                 https://site-c.test:{tls_port} {{\n\
                   tls {} {}\n\
                   module /sum sum\n\
                   serveFiles /files/* {}\n\
                 }}\n\
                 https://site-b.test:{tls_port} {{\n\
                   tls {} {}\n\
                   module /sum sum\n\
                   serveFiles /files/* {}\n\
                 }}\n",
                cert_a.display(),
                key_a.display(),
                files_root.display(),
                cert_a.display(),
                key_a.display(),
                files_root.display(),
                cert_b.display(),
                key_b.display(),
                files_root.display(),
            );
            if include_site_d {
                cfg.push_str(&format!(
                    "https://site-d.test:{tls_port} {{\n\
                       tls {} {}\n\
                       module /sum sum\n\
                       serveFiles /files/* {}\n\
                     }}\n",
                    cert_a.display(),
                    key_a.display(),
                    files_root.display(),
                ));
            }
            cfg
        };

        let config = caph_config::load_str("Caphfile", &make_cfg(false), &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, standard_registry()).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let watcher = tokio::spawn(watch_tls_files(Arc::clone(&shared), Heartbeat::detached()));
        let addr: SocketAddr = ([127, 0, 0, 1], tls_port).into();

        // Open keep-alive no-SNI H1, no-SNI H2, and SNI=site-a.test H2 connections BEFORE rotation.
        let no_sni_h1_v1 = client_tls_config(&[&der_a_v1], &[b"http/1.1"], false);
        let tcp_open = TcpStream::connect(addr).await.unwrap();
        let mut h1_open = caph_tls::stream::connect(
            tcp_open,
            Arc::clone(&no_sni_h1_v1),
            ServerName::try_from("site-a.test").unwrap(),
        )
        .await
        .expect("no-SNI H1 handshake before rotation");
        let mut h1_buf = Vec::new();

        let no_sni_h2_v1 = client_tls_config(&[&der_a_v1], &[b"h2"], false);
        let mut h2_no_sni_open = H2Client::connect(addr, no_sni_h2_v1, "site-a.test").await;

        let sni_h2_v1 = client_tls_config(&[&der_a_v1], &[b"h2"], true);
        let mut h2_sni_open = H2Client::connect(addr, sni_h2_v1, "site-a.test").await;

        // Pre-rotation sanity: open H1 serves module & files for site-a and site-c.
        for (host, path, want_body) in [
            ("site-a.test", "/sum?a=1&b=2", b"{\"sum\":3}".as_slice()),
            ("site-a.test", "/files/hello.txt", b"static-file-ok"),
            ("site-c.test", "/files/hello.txt", b"static-file-ok"),
        ] {
            write_all(
                &mut h1_open,
                format!("GET {path} HTTP/1.1\r\nHost: {host}:{tls_port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            flush(&mut h1_open).await.unwrap();
            let (_, head, body) = read_h1_response(&mut h1_open, &mut h1_buf, false).await;
            assert_eq!(head.status(), 200, "pre-rot H1 {host}{path}");
            assert_eq!(body, want_body);
        }

        // Pre-rotation: distinct-cert site-b.test gets 421 on BOTH module and files routes!
        for path in ["/sum?a=1&b=2", "/files/hello.txt"] {
            let tcp_b = TcpStream::connect(addr).await.unwrap();
            let mut tls_b = caph_tls::stream::connect(
                tcp_b,
                Arc::clone(&no_sni_h1_v1),
                ServerName::try_from("site-a.test").unwrap(),
            )
            .await
            .unwrap();
            write_all(
                &mut tls_b,
                format!("GET {path} HTTP/1.1\r\nHost: site-b.test:{tls_port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            flush(&mut tls_b).await.unwrap();
            let mut bbuf = Vec::new();
            let (_, head, _) = read_h1_response(&mut tls_b, &mut bbuf, false).await;
            assert_eq!(head.status(), 421, "pre-rot H1 no-SNI site-b.test{path}");
        }

        // Atomically rotate cert_a on disk to v2 (covering site-a, site-c, AND new site-d).
        let issued_v2 = selfsigned::generate(
            &["site-a.test", "site-c.test", "site-d.test"],
            Duration::from_secs(7200),
            &[],
        )
        .unwrap();
        let der_a_v2 = issued_v2.cert_der.clone();
        assert_ne!(der_a_v1, der_a_v2);
        let tmp_cert = dir.0.join("rot-ac-v2.cert.pem");
        let tmp_key = dir.0.join("rot-ac-v2.key.pem");
        std::fs::write(&tmp_cert, pem("CERTIFICATE", &issued_v2.cert_der)).unwrap();
        std::fs::write(&tmp_key, pem("PRIVATE KEY", &issued_v2.key_pkcs8)).unwrap();
        std::fs::rename(&tmp_cert, &cert_a).unwrap();
        std::fs::rename(&tmp_key, &key_a).unwrap();

        // Wait for watch_tls_files to publish der_a_v2 on the listener.
        let cfg_v2_only = client_tls_config(&[&der_a_v2], &[b"http/1.1"], false);
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut rotated = false;
        while Instant::now() < deadline {
            if let Ok(tcp) = TcpStream::connect(addr).await
                && caph_tls::stream::connect(
                    tcp,
                    Arc::clone(&cfg_v2_only),
                    ServerName::try_from("site-a.test").unwrap(),
                )
                .await
                .is_ok()
            {
                rotated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(rotated, "watch_tls_files must publish rotated cert_a v2");

        // Post-rotation on ALREADY OPEN keep-alive no-SNI H1 connection (connect_leaf == v1, live == v2):
        // site-a.test and site-c.test MUST keep returning 200 on both module and files routes!
        for (host, path, want_body) in [
            ("site-a.test", "/sum?a=10&b=20", b"{\"sum\":30}".as_slice()),
            ("site-a.test", "/files/hello.txt", b"static-file-ok"),
            ("site-c.test", "/sum?a=20&b=30", b"{\"sum\":50}"),
            ("site-c.test", "/files/hello.txt", b"static-file-ok"),
        ] {
            write_all(
                &mut h1_open,
                format!("GET {path} HTTP/1.1\r\nHost: {host}:{tls_port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            flush(&mut h1_open).await.unwrap();
            let (_, head, body) = read_h1_response(&mut h1_open, &mut h1_buf, false).await;
            assert_eq!(
                head.status(),
                200,
                "already-open no-SNI H1 keep-alive must not return false 421 after rotation for {host}{path}"
            );
            assert_eq!(body, want_body);
        }
        // Distinct-cert site-b.test STILL gets 421 on the already-open no-SNI H1 connection!
        write_all(
            &mut h1_open,
            format!("GET /sum?a=1&b=2 HTTP/1.1\r\nHost: site-b.test:{tls_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        flush(&mut h1_open).await.unwrap();
        let (_, head_421, _) = read_h1_response(&mut h1_open, &mut h1_buf, false).await;
        assert_eq!(head_421.status(), 421);

        // Post-rotation on ALREADY OPEN no-SNI H2 connection (connect_leaf == v1, live == v2):
        for (host, path, want_status, want_body) in [
            (
                "site-a.test",
                "/sum?a=4&b=5",
                "200",
                Some(b"{\"sum\":9}".as_slice()),
            ),
            (
                "site-a.test",
                "/files/hello.txt",
                "200",
                Some(b"static-file-ok".as_slice()),
            ),
            (
                "site-c.test",
                "/files/hello.txt",
                "200",
                Some(b"static-file-ok".as_slice()),
            ),
            ("site-b.test", "/sum?a=1&b=2", "421", None),
            ("site-b.test", "/files/hello.txt", "421", None),
        ] {
            let sid = h2_no_sni_open
                .send_request("GET", &format!("{host}:{tls_port}"), path, &[], None)
                .await;
            let (hdrs, body) = h2_no_sni_open.recv_stream(sid).await;
            assert_eq!(
                h2_header_map(&hdrs).get(":status").map(String::as_str),
                Some(want_status),
                "post-rot H2 no-SNI {host}{path}"
            );
            if let Some(expected) = want_body {
                assert_eq!(body, expected);
            }
        }

        // Post-rotation on ALREADY OPEN coalesced SNI=site-a.test H2 connection:
        let sid_c = h2_sni_open
            .send_request(
                "GET",
                &format!("site-c.test:{tls_port}"),
                "/sum?a=6&b=7",
                &[],
                None,
            )
            .await;
        let (hdrs_c, body_c) = h2_sni_open.recv_stream(sid_c).await;
        assert_eq!(
            h2_header_map(&hdrs_c).get(":status").map(String::as_str),
            Some("200")
        );
        assert_eq!(body_c, br#"{"sum":13}"#);
        let sid_b = h2_sni_open
            .send_request(
                "GET",
                &format!("site-b.test:{tls_port}"),
                "/files/hello.txt",
                &[],
                None,
            )
            .await;
        let (hdrs_b, _) = h2_sni_open.recv_stream(sid_b).await;
        assert_eq!(
            h2_header_map(&hdrs_b).get(":status").map(String::as_str),
            Some("421")
        );

        // Reload adding `site-d.test` sharing rotated cert_a (v2 covers site-d.test, v1 did NOT):
        // already-open v1 connection MUST get 421 for site-d.test (frozen SAN check!),
        // while a fresh v2 connection serves site-d.test with 200 and still gives site-b.test 421.
        let reloaded = caph_config::load_str("Caphfile", &make_cfg(true), &|_| None).unwrap();
        shared.reload(reloaded).unwrap();

        let sid_d_old = h2_no_sni_open
            .send_request(
                "GET",
                &format!("site-d.test:{tls_port}"),
                "/sum?a=1&b=1",
                &[],
                None,
            )
            .await;
        let (hdrs_d_old, _) = h2_no_sni_open.recv_stream(sid_d_old).await;
        assert_eq!(
            h2_header_map(&hdrs_d_old)
                .get(":status")
                .map(String::as_str),
            Some("421"),
            "open v1 connection whose frozen leaf lacks site-d.test SAN must return 421"
        );

        let no_sni_h2_v2 = client_tls_config(&[&der_a_v2], &[b"h2"], false);
        let mut h2_no_sni_new = H2Client::connect(addr, no_sni_h2_v2, "site-a.test").await;
        let sid_d_new = h2_no_sni_new
            .send_request(
                "GET",
                &format!("site-d.test:{tls_port}"),
                "/sum?a=1&b=1",
                &[],
                None,
            )
            .await;
        let (hdrs_d_new, body_d_new) = h2_no_sni_new.recv_stream(sid_d_new).await;
        assert_eq!(
            h2_header_map(&hdrs_d_new)
                .get(":status")
                .map(String::as_str),
            Some("200")
        );
        assert_eq!(body_d_new, br#"{"sum":2}"#);
        let sid_b_new = h2_no_sni_new
            .send_request(
                "GET",
                &format!("site-b.test:{tls_port}"),
                "/files/hello.txt",
                &[],
                None,
            )
            .await;
        let (hdrs_b_new, _) = h2_no_sni_new.recv_stream(sid_b_new).await;
        assert_eq!(
            h2_header_map(&hdrs_b_new)
                .get(":status")
                .map(String::as_str),
            Some("421")
        );

        shared.begin_shutdown();
        tokio::time::timeout(Duration::from_secs(1), watcher)
            .await
            .expect("watch_tls_files exits on shutdown")
            .unwrap();
        listeners.stop_all();
    });
}

// ---------------------------------------------------------------------------
// 13. R2: H1 fast + slow path & H2 slow path panicking module isolation
// ---------------------------------------------------------------------------

struct PanicBodyModule;

impl Module for PanicBodyModule {
    fn accepts_body(&self) -> bool {
        true
    }

    fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.set_status(200);
        resp.set_content_type(b"text/plain");
        resp.push_header(b"X-Tainted", b"must-never-leak");
        resp.set_body(b"TAINTED_BODY");
        panic!("boom-body-module");
    }
}

#[test]
fn h1_fast_and_slow_module_panic_returns_500_with_site_headers_and_preserves_keep_alive() {
    block_on(async {
        let dir = TempDir::new("h1-panic");
        let (cert_path, key_path, cert_der) = write_cert_pair(&dir, "panic-h2", &["localhost"]);
        let plain_port = free_port();
        let tls_port = free_port();
        let http_port = free_port();

        let cfg_str = format!(
            "{{\n  httpPort {http_port}\n  accessLog off\n}}\n\
             http://localhost:{plain_port} {{\n\
               responseHeader X-Site \"panic-safe\"\n\
               module /panic panic_inline\n\
               module /panic-body panic_body\n\
               module /baseline2 sum\n\
             }}\n\
             https://localhost:{tls_port} {{\n\
               tls {} {}\n\
               responseHeader X-Site \"panic-safe\"\n\
               module /panic-slow panic_body\n\
               module /baseline2 sum\n\
             }}\n",
            cert_path.display(),
            key_path.display(),
        );
        let mut reg = ModuleRegistry::new();
        reg.register("panic_inline", Arc::new(PanicInlineModule));
        reg.register("panic_body", Arc::new(PanicBodyModule));
        reg.register("sum", Arc::new(SumModule));

        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, reg).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        // One persistent H1 keep-alive connection exercising fast-path GET panic,
        // fast-path POST body panic, fast-path HEAD panic, and slow-path panics.
        let mut stream = TcpStream::connect(("127.0.0.1", plain_port)).await.unwrap();
        let mut buf = Vec::new();

        // 1. H1 fast path GET /panic -> 500 with site headers, no tainted leak, keep-alive intact.
        write_all(
            &mut stream,
            format!("GET /panic HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (_, head, body) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head.status(), 500);
        assert_eq!(head.header(b"x-site"), Some(&b"panic-safe"[..]));
        assert_eq!(head.header(b"x-tainted"), None);
        assert_eq!(body, b"500 Internal Server Error\n");

        // Follow-up on SAME keep-alive connection proves clean scratch & framing.
        write_all(
            &mut stream,
            format!("GET /baseline2?a=11&b=22 HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (raw_ok, head_ok, body_ok) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(raw_ok.windows(6).any(|w| w == b"date: "));
        assert_eq!(head_ok.status(), 200);
        assert_eq!(head_ok.header(b"x-tainted"), None);
        assert_eq!(body_ok, br#"{"sum":33}"#);

        // 2. H1 fast path bodyful POST /panic-body -> 500 with site headers, keep-alive intact.
        write_all(
            &mut stream,
            format!(
                "POST /panic-body HTTP/1.1\r\nHost: localhost:{plain_port}\r\nContent-Length: 5\r\n\r\nhello"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_pb, body_pb) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head_pb.status(), 500);
        assert_eq!(head_pb.header(b"x-site"), Some(&b"panic-safe"[..]));
        assert_eq!(head_pb.header(b"x-tainted"), None);
        assert_eq!(body_pb, b"500 Internal Server Error\n");

        // 3. H1 fast path HEAD /panic -> 500 with Content-Length and empty wire body.
        write_all(
            &mut stream,
            format!("HEAD /panic HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_h, body_h) = read_h1_response(&mut stream, &mut buf, true).await;
        assert_eq!(head_h.status(), 500);
        assert_eq!(head_h.header(b"x-site"), Some(&b"panic-safe"[..]));
        assert_eq!(head_h.content_length(), Some(26));
        assert!(body_h.is_empty());

        // 4. H1 slow path (`serve_module_slow` via non-canonical target `/x/../panic`):
        write_all(
            &mut stream,
            format!("GET /x/../panic HTTP/1.1\r\nHost: localhost:{plain_port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let (raw_slow, head_slow, body_slow) = read_h1_response(&mut stream, &mut buf, false).await;
        assert!(
            raw_slow.windows(6).any(|w| w == b"Date: "),
            "non-canonical target must hit serve_module_slow"
        );
        assert_eq!(head_slow.status(), 500);
        assert_eq!(head_slow.header(b"x-site"), Some(&b"panic-safe"[..]));
        assert_eq!(head_slow.header(b"x-tainted"), None);
        assert_eq!(body_slow, b"500 Internal Server Error\n");

        // 5. H1 slow path bodyful POST `/x/../panic-body`:
        write_all(
            &mut stream,
            format!(
                "POST /x/../panic-body HTTP/1.1\r\nHost: localhost:{plain_port}\r\nContent-Length: 4\r\n\r\ntest"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_spb, body_spb) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head_spb.status(), 500);
        assert_eq!(head_spb.header(b"x-site"), Some(&b"panic-safe"[..]));
        assert_eq!(head_spb.header(b"x-tainted"), None);
        assert_eq!(body_spb, b"500 Internal Server Error\n");

        // 6. Final follow-up with Connection: close on SAME socket proves complete recovery.
        write_all(
            &mut stream,
            format!(
                "GET /baseline2?a=3&b=4 HTTP/1.1\r\nHost: localhost:{plain_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (_, head_end, body_end) = read_h1_response(&mut stream, &mut buf, false).await;
        assert_eq!(head_end.status(), 200);
        assert_eq!(head_end.header(b"x-tainted"), None);
        assert_eq!(body_end, br#"{"sum":7}"#);

        // 7. H2 slow path (`needs_headers() == true` panicking module hits `serve_module_slow`):
        let tls_addr: SocketAddr = ([127, 0, 0, 1], tls_port).into();
        let auth = format!("localhost:{tls_port}");
        let mut h2 = H2Client::connect(
            tls_addr,
            client_tls_config(&[&cert_der], &[b"h2"], true),
            "localhost",
        )
        .await;
        let sid_p = h2
            .send_request(
                "POST",
                &auth,
                "/panic-slow",
                &[(b"content-length", b"3")],
                Some(b"abc"),
            )
            .await;
        let (hdrs_p, body_p) = h2.recv_stream(sid_p).await;
        let map_p = h2_header_map(&hdrs_p);
        assert_eq!(map_p.get(":status").map(String::as_str), Some("500"));
        assert_eq!(map_p.get("x-site").map(String::as_str), Some("panic-safe"));
        assert!(!map_p.contains_key("x-tainted"));
        assert_eq!(body_p, b"500 Internal Server Error\n");

        let sid_ok = h2
            .send_request("GET", &auth, "/baseline2?a=5&b=6", &[], None)
            .await;
        let (hdrs_ok, body_ok) = h2.recv_stream(sid_ok).await;
        assert_eq!(
            h2_header_map(&hdrs_ok).get(":status").map(String::as_str),
            Some("200")
        );
        assert_eq!(body_ok, br#"{"sum":11}"#);

        assert!(
            caph_obs::trace::anomalies()
                .iter()
                .any(|a| a.signature == "module: handler panicked"),
            "panicking H1/slow module must record Blame::Ours anomaly"
        );

        listeners.stop_all();
    });
}

#[test]
fn h2_inline_headers_and_https_ip_fallback_authority() {
    struct HeaderEchoMod;
    impl Module for HeaderEchoMod {
        fn needs_headers(&self) -> bool {
            true
        }

        fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            if req.path == b"/spec" {
                resp.set_status(200);
                resp.set_content_type(b"text/plain");
                resp.set_body(b"spec ok");
                return;
            }
            resp.set_status(200);
            resp.set_content_type(b"text/plain");
            let out = resp.body_mut();
            out.clear();
            for (name, value) in req.headers.iter() {
                out.extend_from_slice(name);
                out.extend_from_slice(b": ");
                out.extend_from_slice(value);
                out.push(b'\n');
            }
        }
    }

    block_on(async {
        let dir = TempDir::new("h2-inline-headers-ip-fallback");
        let (cert_path, key_path, cert_der) =
            write_cert_pair(&dir, "ip-fallback", &["localhost", "127.0.0.1"]);
        let plain_port = free_port();
        let tls_port = free_port();
        let cfg_str = format!(
            "{{\n  accessLog off\n  httpPort {plain_port}\n  httpsPort {tls_port}\n}}\n\
             http://localhost:{plain_port}, http://127.0.0.1:{plain_port}, :{plain_port} {{\n\
               module /spec /spec/* specmod\n\
             }}\n\
             https://localhost:{tls_port}, https://127.0.0.1:{tls_port} {{\n\
               tls {cert} {key} fallback\n\
               module /spec /spec/* specmod\n\
             }}\n",
            cert = cert_path.display(),
            key = key_path.display(),
        );
        let mut reg = ModuleRegistry::new();
        reg.register("specmod", Arc::new(HeaderEchoMod));
        let config = caph_config::load_str("Caphfile", &cfg_str, &|_| None).unwrap();
        let shared = Shared::new_with_modules(config, reg).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();

        let tls_addr: SocketAddr = ([127, 0, 0, 1], tls_port).into();

        // 1. SNI `localhost` hits inline H2 fast path AND still receives headers.
        let mut h2_sni = H2Client::connect(
            tls_addr,
            client_tls_config(&[&cert_der], &[b"h2"], true),
            "localhost",
        )
        .await;
        let auth_local = format!("localhost:{tls_port}");
        let s1 = h2_sni
            .send_request(
                "GET",
                &auth_local,
                "/spec/headers",
                &[(b"x-probe", b"inline-ok")],
                None,
            )
            .await;
        let (h1, b1) = h2_sni.recv_stream(s1).await;
        assert_eq!(
            h2_header_map(&h1).get(":status").map(String::as_str),
            Some("200")
        );
        let b1_str = String::from_utf8(b1).unwrap();
        assert!(
            b1_str.contains(&format!("host: {auth_local}\n")),
            "{b1_str}"
        );
        assert!(b1_str.contains("x-probe: inline-ok\n"), "{b1_str}");

        // Multiple cookies fall back to RFC 9113 `; ` joining.
        let s2 = h2_sni
            .send_request(
                "GET",
                &auth_local,
                "/spec/headers",
                &[(b"cookie", b"a=1"), (b"cookie", b"b=2")],
                None,
            )
            .await;
        let (h2_resp, b2) = h2_sni.recv_stream(s2).await;
        assert_eq!(
            h2_header_map(&h2_resp).get(":status").map(String::as_str),
            Some("200")
        );
        let b2_str = String::from_utf8(b2).unwrap();
        assert!(b2_str.contains("cookie: a=1; b=2\n"), "{b2_str}");

        // 2. No-SNI client connecting to IP `127.0.0.1` (`h2spec` pattern):
        //    `:authority: 127.0.0.1:<port>` succeeds with 200 OK (NOT 421).
        let mut h2_ip = H2Client::connect(
            tls_addr,
            client_tls_config(&[&cert_der], &[b"h2"], false),
            "127.0.0.1",
        )
        .await;
        let auth_ip = format!("127.0.0.1:{tls_port}");
        let s3 = h2_ip
            .send_request("GET", &auth_ip, "/spec", &[], None)
            .await;
        let (h3, b3) = h2_ip.recv_stream(s3).await;
        assert_eq!(
            h2_header_map(&h3).get(":status").map(String::as_str),
            Some("200")
        );
        assert_eq!(b3, b"spec ok");

        let s4 = h2_ip
            .send_request(
                "GET",
                &auth_ip,
                "/spec/headers",
                &[(b"x-ip-check", b"yes")],
                None,
            )
            .await;
        let (h4, b4) = h2_ip.recv_stream(s4).await;
        assert_eq!(
            h2_header_map(&h4).get(":status").map(String::as_str),
            Some("200")
        );
        let b4_str = String::from_utf8(b4).unwrap();
        assert!(b4_str.contains(&format!("host: {auth_ip}\n")), "{b4_str}");
        assert!(b4_str.contains("x-ip-check: yes\n"), "{b4_str}");

        // Unconfigured host on the same no-SNI connection must still be rejected with 421.
        let s5 = h2_ip
            .send_request("GET", &format!("other.test:{tls_port}"), "/spec", &[], None)
            .await;
        let (h5, _) = h2_ip.recv_stream(s5).await;
        assert_eq!(
            h2_header_map(&h5).get(":status").map(String::as_str),
            Some("421")
        );

        listeners.stop_all();
    });
}
