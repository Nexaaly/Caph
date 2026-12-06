//! UDP and TCP DNS transports over sockets bound by the future proxy caller.
//! Each socket loop takes a heartbeat and can run under proxy supervision;
//! it never returns on a per-packet or per-connection error, since a
//! supervised loop that returns is taken as a deliberate shutdown.

use crate::{
    answer::{self, Zone},
    rrl::Limiter,
    wire::Name,
};
use caph_http::io::{read_buf, write_all};
use caph_obs::tasks::Heartbeat;
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
};

pub type TxtLookup = dyn Fn(&Name) -> Vec<Vec<u8>> + Send + Sync;
#[derive(Clone)]
pub struct Snapshot {
    pub zone: Arc<Zone>,
    pub txt: Arc<TxtLookup>,
}
pub type Handler = Arc<dyn Fn() -> Arc<Snapshot> + Send + Sync>;

/// A supervised caller supplies one already bound socket and heartbeat.
pub async fn serve_udp(
    socket: Arc<UdpSocket>,
    handler: Handler,
    rrl: Arc<Mutex<Limiter>>,
    beat: Heartbeat,
) -> io::Result<()> {
    let epoch = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        beat.beat();
        let packet =
            tokio::time::timeout(Duration::from_secs(30), socket.recv_from(&mut buf)).await;
        let (len, peer) = match packet {
            Ok(Ok(v)) => v,
            // On Linux an ICMP error for an earlier reply (a client that
            // went away) surfaces on the next call: one client's trouble,
            // never a reason to stop answering everyone else. A loop that
            // returns is a shutdown to its supervisor, not a crash.
            Ok(Err(e)) => {
                caph_obs::debug!("dns: udp receive: {e}");
                continue;
            }
            Err(_) => continue,
        };
        if !rrl
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow(peer.ip(), epoch.elapsed())
        {
            continue;
        }
        let snapshot = handler();
        if let Some(reply) = answer::answer(&buf[..len], &snapshot.zone, &*snapshot.txt, false)
            && let Err(e) = socket.send_to(&reply, peer).await
        {
            caph_obs::debug!("dns: udp reply to {peer}: {e}");
        }
    }
}

/// RFC 7766 sections 8 and 10: framed DNS messages, persistent pipelined
/// connections, with explicit resource and idle bounds.
pub async fn serve_tcp(
    listener: Arc<TcpListener>,
    handler: Handler,
    rrl: Arc<Mutex<Limiter>>,
    beat: Heartbeat,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(64));
    let epoch = Instant::now();
    loop {
        beat.beat();
        let accepted = tokio::time::timeout(Duration::from_secs(30), listener.accept()).await;
        let (stream, peer) = match accepted {
            Ok(Ok(v)) => v,
            // ECONNABORTED, EMFILE and friends pass; returning would end the
            // listener for good (see `serve_udp`).
            Ok(Err(e)) => {
                caph_obs::debug!("dns: tcp accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(_) => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let handler = handler.clone();
        let rrl = rrl.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = connection(stream, peer, handler, rrl, epoch).await;
        });
    }
}

const TCP_MESSAGE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_MAX_LIFETIME: Duration = Duration::from_secs(60);
const TCP_MAX_QUERIES: usize = 64;

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    handler: Handler,
    rrl: Arc<Mutex<Limiter>>,
    epoch: Instant,
) -> io::Result<()> {
    connection_with_limits(
        stream,
        peer,
        handler,
        rrl,
        epoch,
        TCP_MESSAGE_TIMEOUT,
        TCP_MAX_LIFETIME,
        TCP_MAX_QUERIES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connection_with_limits(
    mut stream: TcpStream,
    peer: SocketAddr,
    handler: Handler,
    rrl: Arc<Mutex<Limiter>>,
    epoch: Instant,
    message_timeout: Duration,
    max_lifetime: Duration,
    max_queries: usize,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(8192);
    let conn_deadline = tokio::time::Instant::now() + max_lifetime;
    // Per-message deadline: does not reset on partial trickle reads, preventing
    // slowloris clients from holding all 64 TCP slots indefinitely (RFC 7766 §10).
    let mut msg_deadline = (tokio::time::Instant::now() + message_timeout).min(conn_deadline);
    let mut queries = 0usize;
    loop {
        let mut completed = false;
        while buf.len() >= 2 {
            let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if len == 0 || len > 4096 {
                return Ok(());
            }
            if buf.len() < len + 2 {
                break;
            }
            queries += 1;
            if queries > max_queries {
                return Ok(());
            }
            if rrl
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .allow(peer.ip(), epoch.elapsed())
            {
                let snapshot = handler();
                if let Some(reply) =
                    answer::answer(&buf[2..len + 2], &snapshot.zone, &*snapshot.txt, true)
                {
                    let framed_len =
                        u16::try_from(reply.len()).map_err(|_| io::ErrorKind::InvalidData)?;
                    let mut frame = Vec::with_capacity(reply.len() + 2);
                    frame.extend(framed_len.to_be_bytes());
                    frame.extend(reply);
                    let write_deadline =
                        (tokio::time::Instant::now() + message_timeout).min(conn_deadline);
                    tokio::time::timeout_at(write_deadline, write_all(&mut stream, &frame))
                        .await??;
                }
            }
            buf.drain(..len + 2);
            completed = true;
        }
        if completed {
            if queries >= max_queries {
                return Ok(());
            }
            msg_deadline = (tokio::time::Instant::now() + message_timeout).min(conn_deadline);
        }
        // The read future is cancelled only on timeout. Bytes already read
        // live in `buf`; an idle or slowloris connection is then closed.
        if tokio::time::timeout_at(msg_deadline, read_buf(&mut stream, &mut buf)).await?? == 0 {
            return Ok(());
        }
        if buf.len() > 16384 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_slowloris_trickle_times_out_by_message_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let snapshot = Arc::new(Snapshot {
                zone: Arc::new(
                    Zone::new(
                        Name::parse("acme.test").unwrap(),
                        Name::parse("ns.acme.test").unwrap(),
                        Name::parse("hostmaster.acme.test").unwrap(),
                        vec![],
                    )
                    .unwrap(),
                ),
                txt: Arc::new(|_| Vec::new()),
            });
            let handler: Handler = Arc::new(move || Arc::clone(&snapshot));
            let rrl = Arc::new(Mutex::new(Limiter::new(100, 100, 16)));
            let epoch = Instant::now();

            let server = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                connection_with_limits(
                    stream,
                    peer,
                    handler,
                    rrl,
                    epoch,
                    Duration::from_millis(120),
                    Duration::from_secs(5),
                    64,
                )
                .await
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            // Claim a 100-byte DNS message and trickle 1 byte every 35 ms; the
            // connection must still close once the 120 ms per-message budget expires.
            write_all(&mut client, &100u16.to_be_bytes()).await.unwrap();
            let start = Instant::now();
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(35)).await;
                if write_all(&mut client, &[0u8]).await.is_err() {
                    break;
                }
            }
            let result = tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .expect("slowloris connection must terminate")
                .unwrap();
            assert!(result.is_err(), "expected timeout error");
            assert!(
                start.elapsed() < Duration::from_millis(600),
                "took too long: {:?}",
                start.elapsed()
            );
        });
    }
}
