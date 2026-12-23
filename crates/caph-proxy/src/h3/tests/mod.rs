//! Shared test harness for HTTP/3 reactor unit tests (`TestClient`,
//! `MockBatchSocket`, and single/multi-worker `Harness`).

mod fast_path;
mod protocol;

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use caph_codec::base64::pem;
use caph_http::{
    h3::{
        self, code,
        frame::{self, FrameReader, Item, kind},
        server as h3s, setting, stream_type,
    },
    hpack::FieldList,
    qpack,
};
use caph_obs::tasks::Heartbeat;
use caph_quic::{
    cid,
    conn::MIN_DATAGRAM_SIZE,
    crypto::{self, OneRttKeys, TAG_LEN},
    frame::{self as qframe, Frame},
    packet::{self, ConnectionId, Kind, Parsed},
    params::TransportParams,
    ranges::RangeSet,
    streams::Reassembly,
    varint::Reader,
};
use caph_sys::{UdpRxSlot, UdpTxSlot};
use caph_tls::selfsigned;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName},
    quic::{self as tls_quic, KeyChange, Keys, Version},
};
use tokio::sync::watch;

use super::{PortGroup, RetryPolicy, conn::H3Conn, reactor::Reactor, tx::BatchSend};
use crate::runtime::Shared as Server;

pub(super) struct CountWake(pub(super) AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub(super) fn counting_waker() -> (Arc<CountWake>, Waker) {
    let counter = Arc::new(CountWake(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    (counter, waker)
}

#[derive(Clone, Debug)]
pub(super) struct TxRecord {
    pub(super) to: SocketAddr,
    pub(super) segment_size: u16,
    pub(super) raw_len: usize,
}

#[derive(Default)]
pub(super) struct MockSocketState {
    pub(super) blocked: bool,
    pub(super) rx_queue: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Individual UDP datagrams delivered to the wire (GSO bursts split by
    /// `segment_size` just as the Linux kernel does).
    pub(super) sent: Vec<(SocketAddr, Vec<u8>)>,
    /// Raw `sendmmsg_batch` slot metadata observed before kernel GSO splitting.
    pub(super) tx_records: Vec<TxRecord>,
    /// Optional injected error on next `try_send_batch` (consumed once).
    pub(super) next_send_err: Option<i32>,
    /// If `Some(errno)`, every slot with `segment_size > 0` fails with `errno`.
    pub(super) fail_gso_errno: Option<i32>,
    /// If `Some(errno)`, every plain (`segment_size == 0`) slot fails with `errno`.
    pub(super) fail_plain_errno: Option<i32>,
    /// Record of errnos injected on GSO slots (for proving GSO fired before plain fallback).
    pub(super) gso_errors: Vec<i32>,
    /// Optional cap on how many slots one `try_send_batch` call accepts.
    pub(super) max_send_per_call: Option<usize>,
    pub(super) send_wakers: Vec<Waker>,
    pub(super) recv_wakers: Vec<Waker>,
}

#[derive(Clone, Default)]
pub(super) struct MockBatchSocket {
    pub(super) state: Arc<Mutex<MockSocketState>>,
}

impl MockBatchSocket {
    pub(super) fn new(blocked: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockSocketState {
                blocked,
                ..MockSocketState::default()
            })),
        }
    }

    pub(super) fn push_rx(&self, from: SocketAddr, data: Vec<u8>) {
        let mut st = self.state.lock().unwrap();
        st.rx_queue.push_back((from, data));
        for w in st.recv_wakers.drain(..) {
            w.wake();
        }
    }

    pub(super) fn unblock(&self) {
        let mut st = self.state.lock().unwrap();
        st.blocked = false;
        for w in st.send_wakers.drain(..) {
            w.wake();
        }
    }

    pub(super) fn take_sent(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.state.lock().unwrap().sent)
    }

    pub(super) fn take_tx_records(&self) -> Vec<TxRecord> {
        std::mem::take(&mut self.state.lock().unwrap().tx_records)
    }
}

impl BatchSend for MockBatchSocket {
    fn local_port(&self, fallback: u16) -> u16 {
        fallback
    }

    fn try_recv_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &mut [UdpRxSlot],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock().unwrap();
        if st.rx_queue.is_empty() {
            st.recv_wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        let mut count = 0usize;
        while count < slots.len()
            && let Some((from, data)) = st.rx_queue.pop_front()
        {
            let slot = &mut slots[count];
            let n = data.len().min(slot.buf.len());
            slot.buf[..n].copy_from_slice(&data[..n]);
            slot.len = n;
            slot.from = from;
            slot.truncated = data.len() > slot.buf.len();
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    fn try_send_batch(
        &self,
        cx: &mut Context<'_>,
        slots: &[UdpTxSlot<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock().unwrap();
        if st.blocked {
            st.send_wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(errno) = st.next_send_err.take() {
            return Poll::Ready(Err(io::Error::from_raw_os_error(errno)));
        }
        let limit = st
            .max_send_per_call
            .map_or(slots.len(), |cap| cap.min(slots.len()));
        let mut accepted = 0usize;
        for slot in &slots[..limit] {
            if slot.segment_size > 0
                && let Some(errno) = st.fail_gso_errno
            {
                if accepted > 0 {
                    return Poll::Ready(Ok(accepted));
                }
                st.gso_errors.push(errno);
                return Poll::Ready(Err(io::Error::from_raw_os_error(errno)));
            }
            if slot.segment_size == 0
                && let Some(errno) = st.fail_plain_errno
            {
                if accepted > 0 {
                    return Poll::Ready(Ok(accepted));
                }
                return Poll::Ready(Err(io::Error::from_raw_os_error(errno)));
            }
            st.tx_records.push(TxRecord {
                to: slot.to,
                segment_size: slot.segment_size,
                raw_len: slot.data.len(),
            });
            if slot.segment_size > 0 {
                for chunk in slot.data.chunks(usize::from(slot.segment_size)) {
                    st.sent.push((slot.to, chunk.to_vec()));
                }
            } else {
                st.sent.push((slot.to, slot.data.to_vec()));
            }
            accepted += 1;
        }
        Poll::Ready(Ok(accepted))
    }
}

pub(super) struct TempDir(pub(super) PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

static NEXT_TEST_DIR: AtomicUsize = AtomicUsize::new(0);

pub(super) fn test_server_with_global(
    global_extra: &str,
    extra_routes: &str,
) -> (TempDir, Arc<Server>, Arc<rustls::ClientConfig>) {
    let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("caph-h3-reactor-test-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("www")).unwrap();
    let issued = selfsigned::generate(&["h3.test"], Duration::from_secs(3600), &[]).unwrap();
    std::fs::write(dir.join("cert.pem"), pem("CERTIFICATE", &issued.cert_der)).unwrap();
    std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", &issued.key_pkcs8)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issued.cert_der)).unwrap();
    let client_tls = caph_tls::config::client_config(roots, &[b"h3"]).unwrap();

    let d = dir.display();
    let caphfile = format!(
        "{{\n  https_port 8443\n{global_extra}\n}}\n\
         h3.test {{\n  tls {d}/cert.pem {d}/key.pem\n  respond /hello \"hello\"\n{extra_routes}\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let server = Server::new(config).unwrap();
    (TempDir(dir), server, client_tls)
}

pub(super) enum ClientAction {
    Stream {
        id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    },
    FlowCredit {
        stream: u64,
        stream_max: u64,
        conn_max: u64,
    },
    Reset {
        id: u64,
        error: u64,
        final_size: u64,
    },
    Close {
        application: bool,
        error: u64,
    },
    Ping,
}

pub(super) struct TestClient {
    pub(super) tls: tls_quic::ClientConnection,
    pub(super) keys: [Option<Keys>; 2],
    pub(super) one_rtt: Option<OneRttKeys>,
    pub(super) level: usize,
    pub(super) crypto_out: [Vec<u8>; 3],
    pub(super) crypto_sent: [u64; 3],
    pub(super) crypto_in: [Reassembly; 3],
    pub(super) next_pn: [u64; 3],
    pub(super) received: [RangeSet; 3],
    pub(super) ack_owed: [bool; 3],
    pub(super) scid: ConnectionId,
    pub(super) dcid: ConnectionId,
    pub(super) issued_server_cids: Vec<ConnectionId>,
    pub(super) stream_offsets: HashMap<u64, u64>,
    pub(super) actions: VecDeque<ClientAction>,
    pub(super) streams: HashMap<u64, (Vec<u8>, bool)>,
    pub(super) resets: Vec<(u64, u64)>,
    pub(super) stop_sendings: Vec<(u64, u64)>,
    pub(super) max_streams_bidi: Vec<u64>,
    pub(super) closed: Option<u64>,
    pub(super) goaway_before_close: Option<u64>,
    pub(super) stream0_at_close: Option<(Vec<u8>, bool)>,
    pub(super) stateless_resets_received: usize,
}

impl TestClient {
    pub(super) fn with_window(
        config: Arc<rustls::ClientConfig>,
        initial_max_data: u64,
        initial_max_stream_data_bidi_local: u64,
    ) -> TestClient {
        TestClient::with_version(
            config,
            Version::V1,
            initial_max_data,
            initial_max_stream_data_bidi_local,
        )
    }

    pub(super) fn with_version(
        config: Arc<rustls::ClientConfig>,
        version: Version,
        initial_max_data: u64,
        initial_max_stream_data_bidi_local: u64,
    ) -> TestClient {
        let scid = cid::generate();
        let dcid = ConnectionId::new(&cid::random::<12>()).unwrap();
        let mut params = Vec::new();
        TransportParams {
            initial_source_connection_id: Some(scid),
            initial_max_data,
            initial_max_stream_data_bidi_local,
            initial_max_stream_data_uni: 1 << 16,
            initial_max_streams_uni: 4,
            max_idle_timeout: 30_000,
            ..TransportParams::default()
        }
        .encode(&mut params);
        let name = ServerName::try_from("h3.test").unwrap();
        let tls = tls_quic::ClientConnection::new(config, version, name, params).unwrap();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let mut client = TestClient {
            tls,
            keys: [
                Some(suite.keys(dcid.as_slice(), rustls::Side::Client, Version::V1)),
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
            issued_server_cids: Vec::new(),
            stream_offsets: HashMap::new(),
            actions: VecDeque::new(),
            streams: HashMap::new(),
            resets: Vec::new(),
            stop_sendings: Vec::new(),
            max_streams_bidi: Vec::new(),
            closed: None,
            goaway_before_close: None,
            stream0_at_close: None,
            stateless_resets_received: 0,
        };
        client.drive_tls();
        client
    }

    pub(super) fn drive_tls(&mut self) {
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

    pub(super) fn send_stream(&mut self, id: u64, data: &[u8], fin: bool) {
        let mut pos = 0;
        if data.is_empty() {
            let offset = *self.stream_offsets.entry(id).or_insert(0);
            self.actions.push_back(ClientAction::Stream {
                id,
                offset,
                data: Vec::new(),
                fin,
            });
            return;
        }
        while pos < data.len() {
            // Stay below the server's advertised `MAX_UDP_PAYLOAD_SIZE` (4096 B).
            let end = (pos + 2048).min(data.len());
            let offset = *self.stream_offsets.entry(id).or_insert(0);
            let chunk_fin = fin && end == data.len();
            self.actions.push_back(ClientAction::Stream {
                id,
                offset,
                data: data[pos..end].to_vec(),
                fin: chunk_fin,
            });
            *self.stream_offsets.get_mut(&id).unwrap() += (end - pos) as u64;
            pos = end;
        }
    }

    pub(super) fn send_flow_credit(&mut self, stream: u64, stream_max: u64, conn_max: u64) {
        self.actions.push_back(ClientAction::FlowCredit {
            stream,
            stream_max,
            conn_max,
        });
    }

    pub(super) fn send_reset(&mut self, id: u64, error: u64) {
        let final_size = *self.stream_offsets.get(&id).unwrap_or(&0);
        self.actions.push_back(ClientAction::Reset {
            id,
            error,
            final_size,
        });
    }

    pub(super) fn send_close(&mut self, application: bool, error: u64) {
        self.actions
            .push_back(ClientAction::Close { application, error });
    }

    pub(super) fn send_ping(&mut self) {
        self.actions.push_back(ClientAction::Ping);
    }

    pub(super) fn datagram(&mut self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut initial = false;
        for level in 0..3 {
            let has_keys = if level == 2 {
                self.one_rtt.is_some() && !self.tls.is_handshaking()
            } else {
                self.keys[level].is_some()
            };
            let has_actions = level == 2 && !self.actions.is_empty();
            if !has_keys
                || (self.crypto_out[level].is_empty() && !self.ack_owed[level] && !has_actions)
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
                    packet::write_short_header(&mut buf, &self.dcid, false, phase, pn, 2),
                )
            } else {
                let kind = if level == 0 {
                    Kind::Initial
                } else {
                    Kind::Handshake
                };
                let (l, p) =
                    packet::write_long_header(&mut buf, kind, &self.dcid, &self.scid, pn, 2);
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
                && let Some(action) = self.actions.pop_front()
            {
                match action {
                    ClientAction::Stream {
                        id,
                        offset,
                        data,
                        fin,
                    } => qframe::write_stream(&mut buf, id, offset, &data, fin, true),
                    ClientAction::FlowCredit {
                        stream,
                        stream_max,
                        conn_max,
                    } => {
                        qframe::write_max_stream_data(&mut buf, stream, stream_max);
                        qframe::write_max_data(&mut buf, conn_max);
                    }
                    ClientAction::Reset {
                        id,
                        error,
                        final_size,
                    } => qframe::write_reset_stream(&mut buf, id, error, final_size),
                    ClientAction::Close { application, error } => {
                        qframe::write_connection_close(&mut buf, application, error, 0, b"");
                    }
                    ClientAction::Ping => {
                        qframe::write_ping(&mut buf);
                    }
                }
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
                packet::patch_length(&mut buf, at, length);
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

    pub(super) fn receive(&mut self, mut datagram: Vec<u8>) {
        let mut offset = 0;
        while offset < datagram.len() {
            let packet = &mut datagram[offset..];
            let Some(Parsed::Packet(header)) = packet::parse(packet, cid::LOCAL_CID_LEN) else {
                return;
            };
            let (kind, scid, pn_offset, end) =
                (header.kind, header.scid, header.pn_offset, header.end);
            offset += end;
            let packet = &mut packet[..end];
            let level = match kind {
                Kind::Initial => 0,
                Kind::Handshake => 1,
                _ => 2,
            };
            if level < 2 {
                self.dcid = scid;
            }
            let largest = self.received[level].max();
            let (unmasked, len) = if level == 2 {
                let Some(keys) = self.one_rtt.as_mut() else {
                    self.stateless_resets_received += 1;
                    return;
                };
                let Some(u) = crypto::unmask(packet, pn_offset, largest, keys.header_remote())
                else {
                    self.stateless_resets_received += 1;
                    return;
                };
                match keys.open(packet, &u) {
                    Some((len, _)) => (u, len),
                    None => {
                        self.stateless_resets_received += 1;
                        return;
                    }
                }
            } else {
                let keys = self.keys[level].as_ref().expect("keys for level");
                let u = crypto::unmask(packet, pn_offset, largest, &*keys.remote.header).unwrap();
                let len = crypto::open(packet, &u, &*keys.remote.packet).expect("packet opens");
                (u, len)
            };
            self.received[level].insert(unmasked.pn..unmasked.pn + 1);
            let payload = packet[unmasked.header_end..unmasked.header_end + len].to_vec();
            let mut r = Reader::new(&payload);
            while !r.is_empty() {
                let frame = qframe::parse(&mut r).expect("server frames parse");
                if frame.is_ack_eliciting() {
                    self.ack_owed[level] = true;
                }
                match frame {
                    Frame::Crypto { offset, data } => {
                        self.crypto_in[level].insert(offset, data);
                        let n = self.crypto_in[level].readable();
                        if n > 0 {
                            self.tls
                                .read_hs(self.crypto_in[level].peek())
                                .expect("server TLS valid");
                            self.crypto_in[level].consume(n);
                            self.drive_tls();
                        }
                    }
                    Frame::Stream {
                        id,
                        offset,
                        data,
                        fin,
                    } => {
                        let entry = self.streams.entry(id).or_default();
                        let end = offset as usize + data.len();
                        if entry.0.len() < end {
                            entry.0.resize(end, 0);
                        }
                        entry.0[offset as usize..end].copy_from_slice(data);
                        entry.1 |= fin;
                    }
                    Frame::NewConnectionId { id, .. } => {
                        self.issued_server_cids.push(id);
                    }
                    Frame::ResetStream { id, error, .. } => self.resets.push((id, error)),
                    Frame::StopSending { id, error } => self.stop_sendings.push((id, error)),
                    Frame::MaxStreams { bidi: true, max } => self.max_streams_bidi.push(max),
                    Frame::ConnectionClose { error, .. } if self.closed.is_none() => {
                        self.goaway_before_close = parse_control_goaway(&self.streams);
                        self.stream0_at_close = self.streams.get(&0).cloned();
                        self.closed = Some(error);
                    }
                    _ => {}
                }
            }
        }
    }
}

pub(super) fn parse_control_goaway(streams: &HashMap<u64, (Vec<u8>, bool)>) -> Option<u64> {
    let (bytes, _) = streams.get(&3)?;
    let (ty, used) = frame::read_varint(bytes)?;
    assert_eq!(ty, stream_type::CONTROL);
    let mut reader = FrameReader::default();
    reader.push(&bytes[used..]);
    while let Some(item) = reader
        .next(16 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
        .ok()?
    {
        if let Item::Frame {
            ty: kind::GOAWAY,
            payload,
        } = item
        {
            return frame::single_varint(&payload).ok();
        }
    }
    None
}

pub(super) fn h3_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut section = Vec::new();
    qpack::encode(
        fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
        &mut section,
    );
    let mut out = Vec::new();
    frame::write_headers(&mut out, &section);
    out
}

pub(super) fn h3_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    h3s::data_header(payload.len(), &mut out);
    out.extend_from_slice(payload);
    out
}

pub(super) fn h3_control_settings() -> Vec<u8> {
    h3_control_settings_with_max(64 * 1024)
}

pub(super) fn h3_control_settings_with_max(max_field_section: u64) -> Vec<u8> {
    let mut out = vec![stream_type::CONTROL as u8];
    frame::write_settings(
        &mut out,
        &[(setting::MAX_FIELD_SECTION_SIZE, max_field_section)],
    );
    out
}

pub(super) fn decode_h3_response_body(bytes: &[u8]) -> Vec<u8> {
    let mut reader = FrameReader::default();
    reader.push(bytes);
    let mut body = Vec::new();
    while let Some(item) = reader
        .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
        .unwrap()
    {
        if let Item::Data(chunk) = item {
            body.extend_from_slice(&chunk);
        }
    }
    body
}

pub(super) fn decode_h3_response(bytes: &[u8]) -> (BTreeMap<String, Vec<String>>, Vec<u8>) {
    let mut reader = FrameReader::default();
    reader.push(bytes);
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut body = Vec::new();
    while let Some(item) = reader
        .next(64 * 1024, h3::H3Error::new(code::EXCESSIVE_LOAD, ""))
        .unwrap()
    {
        match item {
            Item::Frame {
                ty: kind::HEADERS,
                payload,
            } => {
                let mut list = FieldList::default();
                qpack::decode(&payload, 64 * 1024, &mut list).unwrap();
                for (n, v) in list.iter() {
                    headers
                        .entry(String::from_utf8_lossy(n).into_owned())
                        .or_default()
                        .push(String::from_utf8_lossy(v).into_owned());
                }
            }
            Item::Data(chunk) => body.extend_from_slice(&chunk),
            _ => {}
        }
    }
    assert!(reader.at_boundary(), "response stream ends cleanly");
    (headers, body)
}

pub(super) struct Harness {
    pub(super) dir: TempDir,
    pub(super) server: Arc<Server>,
    pub(super) socket: MockBatchSocket,
    pub(super) client: Box<TestClient>,
    pub(super) reactor: Box<Reactor<MockBatchSocket>>,
    pub(super) _stop_tx: watch::Sender<bool>,
    pub(super) remote: SocketAddr,
    pub(super) gso_flag: Arc<AtomicBool>,
}

impl Harness {
    pub(super) fn new(extra_routes: &str, socket: MockBatchSocket) -> Box<Harness> {
        Harness::with_window(extra_routes, socket, 4 << 20, 4 << 20)
    }

    pub(super) fn with_window(
        extra_routes: &str,
        socket: MockBatchSocket,
        initial_max_data: u64,
        initial_max_stream_data_bidi_local: u64,
    ) -> Box<Harness> {
        Harness::with_config(
            "",
            extra_routes,
            socket,
            initial_max_data,
            initial_max_stream_data_bidi_local,
        )
    }

    pub(super) fn with_config(
        global_extra: &str,
        extra_routes: &str,
        socket: MockBatchSocket,
        initial_max_data: u64,
        initial_max_stream_data_bidi_local: u64,
    ) -> Box<Harness> {
        let (dir, server, client_tls) = test_server_with_global(global_extra, extra_routes);
        let mut client = Box::new(TestClient::with_window(
            client_tls,
            initial_max_data,
            initial_max_stream_data_bidi_local,
        ));
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (port_shared, mut rxs) = PortGroup::create(1);
        let rx_slot = Arc::new(Mutex::new(rxs.pop()));
        let gso_flag = Arc::new(AtomicBool::new(true));
        let mut reactor = Box::new(Reactor::new(
            Arc::clone(&server),
            socket.clone(),
            8443,
            0,
            port_shared,
            Some(rx_slot),
            stop_rx,
            None,
            Heartbeat::detached(),
            RetryPolicy::Never,
            Some(Arc::clone(&gso_flag)),
        ));
        while let Some(data) = client.datagram() {
            socket.push_rx(remote, data);
        }
        let (_, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        let _ = reactor.poll(&mut cx);
        Box::new(Harness {
            dir,
            server,
            socket,
            client,
            reactor,
            _stop_tx: stop_tx,
            remote,
            gso_flag,
        })
    }

    pub(super) fn conn(&self) -> &H3Conn {
        self.reactor.connections.get(&0).expect("connection 0")
    }

    pub(super) fn conn_mut(&mut self) -> &mut H3Conn {
        self.reactor.connections.get_mut(&0).expect("connection 0")
    }

    pub(super) fn send_client_datagrams(&mut self) {
        while let Some(data) = self.client.datagram() {
            self.socket.push_rx(self.remote, data);
        }
    }

    /// Pumps packets between `client` and `reactor` until quiescent.
    pub(super) async fn pump(&mut self) {
        let (_, waker) = counting_waker();
        for _ in 0..400 {
            let mut moved = false;
            for (_, datagram) in self.socket.take_sent() {
                self.client.receive(datagram);
                moved = true;
            }
            for _ in 0..32 {
                let Some(data) = self.client.datagram() else {
                    break;
                };
                self.socket.push_rx(self.remote, data);
                moved = true;
            }
            let mut cx = Context::from_waker(&waker);
            let _ = self.reactor.poll(&mut cx);
            for (_, datagram) in self.socket.take_sent() {
                self.client.receive(datagram);
                moved = true;
            }
            if !moved {
                tokio::task::yield_now().await;
                let mut cx = Context::from_waker(&waker);
                let _ = self.reactor.poll(&mut cx);
                if self.socket.state.lock().unwrap().sent.is_empty()
                    && self.client.actions.is_empty()
                    && !self.client.ack_owed.iter().any(|&a| a)
                {
                    break;
                }
            }
        }
    }

    pub(super) async fn establish_h3(&mut self) {
        self.pump().await;
        assert!(self.conn().quic.is_established());
        self.client.send_stream(2, &h3_control_settings(), false);
        self.pump().await;
        assert!(
            self.client.streams.contains_key(&3),
            "server control stream SETTINGS received"
        );
    }
}

pub(super) fn run_rt<F: Future<Output = ()>>(fut: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut);
}
