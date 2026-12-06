//! Small bounded DNS stub resolver for checking ACME delegation. Each UDP
//! socket is connected to one configured server, so source validation is
//! enforced by the kernel in addition to ID and question checks.

use crate::wire::{self, Data, Header, Message, Name, Record};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use caph_http::io::{read_buf, write_all};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::net::{TcpStream, UdpSocket};

const ATTEMPT: Duration = Duration::from_secs(1);
const BUDGET: Duration = Duration::from_secs(5);
const MAX_TCP: usize = 16384;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Random,
    Malformed,
    NoServers,
    CnameLoop,
    CnameLimit,
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Records(Vec<Record>),
    NxDomain,
    NoData,
    ServFail,
    Refused,
    OtherRcode(u8),
    Timeout,
}

pub struct Resolver {
    servers: Vec<SocketAddr>,
    attempt: Duration,
    budget: Duration,
}

impl Resolver {
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            attempt: ATTEMPT,
            budget: BUDGET,
        }
    }

    pub fn system() -> Result<Self, Error> {
        let conf = std::fs::read_to_string("/etc/resolv.conf")?;
        let servers = conf
            .lines()
            .filter_map(|line| {
                let mut parts = line.split('#').next()?.split_whitespace();
                if parts.next()? != "nameserver" {
                    return None;
                }
                parts
                    .next()?
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            })
            .collect::<Vec<_>>();
        if servers.is_empty() {
            Err(Error::NoServers)
        } else {
            Ok(Self::new(servers))
        }
    }

    /// Asks configured recursive servers (`RD=1`) or a specific authority
    /// (`RD=0`). CNAME following is a separate call below.
    pub async fn lookup(
        &self,
        name: &Name,
        kind: u16,
        authority: Option<SocketAddr>,
    ) -> Result<Outcome, Error> {
        name.check().map_err(|_| Error::Malformed)?;
        let targets: Vec<_> = authority.map_or_else(|| self.servers.clone(), |a| vec![a]);
        if targets.is_empty() {
            return Err(Error::NoServers);
        }
        let end = Instant::now() + self.budget;
        let mut last_err = None;
        let mut timed_out = false;
        for _ in 0..2 {
            for target in &targets {
                let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                    return Ok(Outcome::Timeout);
                };
                let limit = self.attempt.min(remaining);
                match self
                    .once(name, kind, *target, authority.is_none(), limit)
                    .await
                {
                    Ok(Some(msg)) => return Ok(classify(msg, name, kind)),
                    Ok(None) => timed_out = true,
                    Err(Error::Random) => return Err(Error::Random),
                    Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut => timed_out = true,
                    // Fail over to remaining configured nameservers on per-server
                    // I/O errors (e.g. ENETUNREACH/ECONNREFUSED) or malformed replies.
                    Err(e @ (Error::Io(_) | Error::Malformed)) => last_err = Some(e),
                    Err(e) => return Err(e),
                }
            }
        }
        if timed_out {
            Ok(Outcome::Timeout)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(Outcome::Timeout)
        }
    }

    async fn once(
        &self,
        name: &Name,
        kind: u16,
        target: SocketAddr,
        rd: bool,
        limit: Duration,
    ) -> Result<Option<Message>, Error> {
        let mut id = [0u8; 2];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| Error::Random)?;
        let id = u16::from_be_bytes(id);
        let query = build_query(id, name, kind, rd)?;
        let bind = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(target).await?;
        sock.send(&query).await?;
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; 4096];
        loop {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let len = match tokio::time::timeout(left, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Ok(None),
            };
            let Ok(msg) = wire::parse(&buf[..len]) else {
                continue;
            };
            if !matching(&msg, id, name, kind) {
                continue;
            }
            if msg.header.flags & 0x0200 != 0 {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    return Ok(None);
                };
                return match tokio::time::timeout(left, tcp_query(target, &query, id, name, kind))
                    .await
                {
                    Ok(v) => v.map(Some),
                    Err(_) => Ok(None),
                };
            }
            return Ok(Some(msg));
        }
    }

    /// Follows at most eight CNAMEs and rejects loops. The result retains
    /// NXDOMAIN, NODATA, SERVFAIL and timeout as distinct outcomes.
    pub async fn lookup_following(&self, name: &Name, kind: u16) -> Result<Outcome, Error> {
        let mut current = name.clone();
        let mut visited = HashSet::new();
        for _ in 0..8 {
            let key = current
                .0
                .iter()
                .map(|l| l.to_ascii_lowercase())
                .collect::<Vec<_>>();
            if !visited.insert(key) {
                return Err(Error::CnameLoop);
            }
            let result = self.lookup(&current, kind, None).await?;
            if let Outcome::Records(records) = &result {
                if records.iter().any(|r| r.kind == kind) {
                    return Ok(result);
                }
                if let Some(Data::Name(next)) = records
                    .iter()
                    .find(|r| r.kind == wire::CNAME)
                    .map(|r| &r.data)
                {
                    current = next.clone();
                    continue;
                }
            }
            return Ok(result);
        }
        Err(Error::CnameLimit)
    }
}

fn build_query(id: u16, name: &Name, kind: u16, rd: bool) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    Header {
        id,
        flags: if rd { 0x0100 } else { 0 },
        qd: 1,
        an: 0,
        ns: 0,
        ar: 1,
    }
    .write(&mut out);
    wire::put_name(&mut out, name).map_err(|_| Error::Malformed)?;
    out.extend(kind.to_be_bytes());
    out.extend(1u16.to_be_bytes());
    wire::put_record(
        &mut out,
        &Record {
            name: Name(vec![]),
            kind: wire::OPT,
            class: 1232,
            ttl: 0,
            data: Data::Opt(vec![]),
        },
        None,
    )
    .map_err(|_| Error::Malformed)?;
    Ok(out)
}

fn matching(msg: &Message, id: u16, name: &Name, kind: u16) -> bool {
    msg.header.flags & 0x8000 != 0
        && msg.header.id == id
        && msg.header.qd == 1
        && msg.questions.len() == 1
        && msg.questions[0].name.eq_dns(name)
        && msg.questions[0].kind == kind
        && msg.questions[0].class == 1
}

async fn tcp_query(
    target: SocketAddr,
    query: &[u8],
    id: u16,
    name: &Name,
    kind: u16,
) -> Result<Message, Error> {
    let mut stream = TcpStream::connect(target).await?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend((query.len() as u16).to_be_bytes());
    frame.extend(query);
    write_all(&mut stream, &frame).await?;
    let mut buf = Vec::new();
    while buf.len() < 2 {
        if read_buf(&mut stream, &mut buf).await? == 0 {
            return Err(Error::Malformed);
        }
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len == 0 || len > MAX_TCP {
        return Err(Error::Malformed);
    }
    while buf.len() < len + 2 {
        if read_buf(&mut stream, &mut buf).await? == 0 {
            return Err(Error::Malformed);
        }
    }
    let msg = wire::parse(&buf[2..len + 2]).map_err(|_| Error::Malformed)?;
    if !matching(&msg, id, name, kind) || msg.header.flags & 0x0200 != 0 {
        return Err(Error::Malformed);
    }
    Ok(msg)
}

fn classify(msg: Message, name: &Name, kind: u16) -> Outcome {
    match msg.header.flags & 15 {
        3 => Outcome::NxDomain,
        2 => Outcome::ServFail,
        5 => Outcome::Refused,
        0 => {
            let mut current = name.clone();
            let mut selected = Vec::new();
            for _ in 0..8 {
                let found = msg
                    .answers
                    .iter()
                    .filter(|r| r.name.eq_dns(&current) && r.kind == kind)
                    .cloned()
                    .collect::<Vec<_>>();
                if !found.is_empty() {
                    selected.extend(found);
                    break;
                }
                let Some(cname) = msg
                    .answers
                    .iter()
                    .find(|r| r.name.eq_dns(&current) && r.kind == wire::CNAME)
                else {
                    break;
                };
                let Data::Name(next) = &cname.data else {
                    break;
                };
                selected.push(cname.clone());
                current = next.clone();
            }
            if selected.is_empty() {
                Outcome::NoData
            } else {
                Outcome::Records(selected)
            }
        }
        x => Outcome::OtherRcode(x as u8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolv_conf_nameserver_shape() {
        let q = build_query(42, &Name::parse("acme.test").unwrap(), wire::TXT, true).unwrap();
        let m = wire::parse(&q).unwrap();
        assert_eq!(m.header.flags & 0x0100, 0x0100);
        assert_eq!(m.additional[0].class, 1232);
    }
    #[test]
    fn mismatched_id_and_question_are_rejected() {
        let n = Name::parse("acme.test").unwrap();
        let mut q = build_query(42, &n, wire::TXT, true).unwrap();
        q[2] |= 0x80;
        let m = wire::parse(&q).unwrap();
        assert!(matching(&m, 42, &n, wire::TXT));
        assert!(!matching(&m, 43, &n, wire::TXT));
        assert!(!matching(
            &m,
            42,
            &Name::parse("other.test").unwrap(),
            wire::TXT
        ));
    }
    #[test]
    fn rcode_outcomes_stay_distinct() {
        let n = Name::parse("acme.test").unwrap();
        let q = build_query(1, &n, wire::TXT, true).unwrap();
        for (code, want) in [
            (3, Outcome::NxDomain),
            (2, Outcome::ServFail),
            (5, Outcome::Refused),
        ] {
            let mut m = wire::parse(&q).unwrap();
            m.header.flags = 0x8000 | code;
            assert_eq!(classify(m, &n, wire::TXT), want);
        }
    }

    #[test]
    fn unrelated_answer_owner_cannot_satisfy_lookup() {
        let name = Name::parse("wanted.test").unwrap();
        let mut msg = wire::parse(&build_query(1, &name, wire::TXT, true).unwrap()).unwrap();
        msg.header.flags = 0x8000;
        msg.answers.push(Record {
            name: Name::parse("other.test").unwrap(),
            kind: wire::TXT,
            class: 1,
            ttl: 1,
            data: Data::Txt(vec![b"wrong".to_vec()]),
        });
        assert_eq!(classify(msg, &name, wire::TXT), Outcome::NoData);
    }

    #[test]
    fn fails_over_to_second_nameserver_after_first_refuses() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Grab a port and close it immediately so ICMP port-unreachable
            // produces ConnectionRefused on the connected UDP socket.
            let dead = {
                let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                s.local_addr().unwrap()
            };
            let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let live_addr = live.local_addr().unwrap();
            let name = Name::parse("failover.test").unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, peer) = live.recv_from(&mut buf).await.unwrap();
                let mut msg = wire::parse(&buf[..n]).unwrap();
                msg.header.flags = 0x8000;
                msg.header.an = 1;
                msg.header.ar = 0;
                msg.additional.clear();
                msg.answers.push(Record {
                    name: msg.questions[0].name.clone(),
                    kind: wire::TXT,
                    class: 1,
                    ttl: 60,
                    data: Data::Txt(vec![b"ok".to_vec()]),
                });
                let mut out = Vec::new();
                msg.header.write(&mut out);
                wire::put_name(&mut out, &msg.questions[0].name).unwrap();
                out.extend(wire::TXT.to_be_bytes());
                out.extend(1u16.to_be_bytes());
                wire::put_record(&mut out, &msg.answers[0], None).unwrap();
                live.send_to(&out, peer).await.unwrap();
            });
            let resolver = Resolver::new(vec![dead, live_addr]);
            let outcome = resolver.lookup(&name, wire::TXT, None).await.unwrap();
            assert!(
                matches!(outcome, Outcome::Records(ref rs) if rs.len() == 1),
                "{outcome:?}"
            );
            server.await.unwrap();
        });
    }
}
