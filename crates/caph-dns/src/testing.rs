//! A scripted recursive resolver for tests (the `testing` feature; never in
//! a release build). It answers from records the test sets, follows a CNAME
//! the way a recursive resolver would (returning the chain and the final
//! answer in one reply, RFC 1034 section 4.3.2), and forwards names under one
//! zone to an authority: our own DNS server, as the real delegation would.
//! Pebble (`-dnsserver`, which asks over TCP only) and the DNS-01 readiness
//! probe (UDP first) both ask it, so it answers on UDP and TCP (RFC 7766).

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use caph_http::io::{read_buf, write_all};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::wire::{self, Data, Header, Name, Record};

type Records = HashMap<(String, u16), Vec<Record>>;

pub struct Resolver {
    pub addr: SocketAddr,
    records: Arc<Mutex<Records>>,
}

impl Resolver {
    /// Starts answering on a free loopback port, UDP and TCP. Names under
    /// `forward.0` are asked of `forward.1`; unknown names get `default_a`
    /// for A queries (or NXDOMAIN).
    pub async fn start(
        forward: Option<(Name, SocketAddr)>,
        default_a: Option<Ipv4Addr>,
    ) -> Resolver {
        // The same port for both transports: another test may take the TCP
        // side of a free UDP port first, so try a few.
        let (socket, listener) = loop {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let addr = socket.local_addr().expect("address");
            if let Ok(listener) = TcpListener::bind(addr).await {
                break (Arc::new(socket), listener);
            }
        };
        let addr = socket.local_addr().expect("address");
        let records: Arc<Mutex<Records>> = Arc::default();
        let context = Arc::new(Context {
            records: Arc::clone(&records),
            forward,
            default_a,
        });
        let udp = Arc::clone(&context);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let query = buf[..len].to_vec();
                let (socket, context) = (Arc::clone(&socket), Arc::clone(&udp));
                tokio::spawn(async move {
                    if let Some(reply) = answer(&query, &context).await {
                        let _ = socket.send_to(&reply, peer).await;
                    }
                });
            }
        });
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(serve_tcp(stream, Arc::clone(&context)));
            }
        });
        Resolver { addr, records }
    }

    /// Sets the records of `name` and `kind` (replacing any).
    pub fn set(&self, name: &str, kind: u16, data: Vec<Data>) {
        let owner = Name::parse(name).expect("valid name");
        let records = data
            .into_iter()
            .map(|data| Record {
                name: owner.clone(),
                kind,
                class: 1,
                ttl: 1,
                data,
            })
            .collect();
        self.records
            .lock()
            .unwrap()
            .insert((key(&owner), kind), records);
    }

    pub fn remove(&self, name: &str, kind: u16) {
        let owner = Name::parse(name).expect("valid name");
        self.records.lock().unwrap().remove(&(key(&owner), kind));
    }
}

fn key(name: &Name) -> String {
    name.0
        .iter()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}

struct Context {
    records: Arc<Mutex<Records>>,
    forward: Option<(Name, SocketAddr)>,
    default_a: Option<Ipv4Addr>,
}

/// Length-prefixed queries on one connection, answered in order.
async fn serve_tcp(mut stream: TcpStream, context: Arc<Context>) {
    let mut buf = Vec::new();
    loop {
        while buf.len() >= 2 {
            let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            if buf.len() < len + 2 {
                break;
            }
            let Some(reply) = answer(&buf[2..len + 2], &context).await else {
                return;
            };
            let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
            frame.extend(reply);
            if write_all(&mut stream, &frame).await.is_err() {
                return;
            }
            buf.drain(..len + 2);
        }
        if !matches!(read_buf(&mut stream, &mut buf).await, Ok(1..)) {
            return;
        }
    }
}

enum Found {
    Records(Vec<Record>),
    NoData,
    NxDomain,
}

async fn answer(query: &[u8], context: &Context) -> Option<Vec<u8>> {
    let message = wire::parse(query).ok()?;
    let question = message.questions.first()?.clone();
    let mut answers = Vec::new();
    let mut name = question.name.clone();
    let mut rcode = 0;
    // At most eight CNAME links, like a resolver's own limit.
    for _ in 0..8 {
        match find(&name, question.kind, context).await {
            Found::Records(records) => {
                let next = records.iter().find_map(|r| match &r.data {
                    Data::Name(target) if r.kind == wire::CNAME && question.kind != wire::CNAME => {
                        Some(target.clone())
                    }
                    _ => None,
                });
                answers.extend(records);
                match next {
                    Some(target) => name = target,
                    None => break,
                }
            }
            Found::NoData => break,
            Found::NxDomain => {
                if answers.is_empty() {
                    rcode = 3;
                }
                break;
            }
        }
    }
    let mut out = Vec::new();
    Header {
        id: message.header.id,
        // QR, the query's RD, RA (a recursive resolver), the result code.
        flags: 0x8000 | (message.header.flags & 0x0100) | 0x0080 | rcode,
        qd: 1,
        an: answers.len() as u16,
        ns: 0,
        ar: 0,
    }
    .write(&mut out);
    out.extend_from_slice(&question.raw);
    for record in &answers {
        wire::put_record(&mut out, record, None).ok()?;
    }
    Some(out)
}

async fn find(name: &Name, kind: u16, context: &Context) -> Found {
    if let Some((zone, authority)) = &context.forward
        && name.within(zone)
    {
        return ask(name, kind, *authority).await;
    }
    let table = context.records.lock().unwrap();
    if let Some(records) = table.get(&(key(name), kind)) {
        return Found::Records(records.clone());
    }
    if let Some(cname) = table.get(&(key(name), wire::CNAME)) {
        return Found::Records(cname.clone());
    }
    if table.keys().any(|(owner, _)| *owner == key(name)) {
        return Found::NoData;
    }
    match (kind, context.default_a) {
        (wire::A, Some(ip)) => Found::Records(vec![Record {
            name: name.clone(),
            kind: wire::A,
            class: 1,
            ttl: 1,
            data: Data::A(ip),
        }]),
        (_, Some(_)) => Found::NoData,
        _ => Found::NxDomain,
    }
}

/// Asks the authority for `name` (RD=0), as a resolver following the
/// delegation would.
async fn ask(name: &Name, kind: u16, authority: SocketAddr) -> Found {
    let resolver = crate::resolve::Resolver::new(vec![authority]);
    match tokio::time::timeout(
        Duration::from_secs(3),
        resolver.lookup(name, kind, Some(authority)),
    )
    .await
    {
        Ok(Ok(crate::resolve::Outcome::Records(records))) => Found::Records(records),
        Ok(Ok(crate::resolve::Outcome::NxDomain)) => Found::NxDomain,
        _ => Found::NoData,
    }
}
