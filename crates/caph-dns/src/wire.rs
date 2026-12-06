//! Bounds-checked DNS wire format (RFC 1035 section 4) with backward-only
//! compression pointers and EDNS OPT records (RFC 6891).

use std::net::{Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const DS: u16 = 43;
pub const OPT: u16 = 41;
pub const CAA: u16 = 257;
pub const ANY: u16 = 255;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Name(pub Vec<Vec<u8>>);

/// Dotted, without the root's trailing dot. Bytes other than letters, digits,
/// `-`, `_` and `*` print as `\DDD` (RFC 1035 section 5.1), so a name from an
/// answer can neither fake a label boundary nor put control characters in a
/// log line or terminal.
impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, label) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            for &b in label {
                if b.is_ascii_alphanumeric() || b"-_*".contains(&b) {
                    write!(f, "{}", b as char)?;
                } else {
                    write!(f, "\\{b:03}")?;
                }
            }
        }
        Ok(())
    }
}

impl Name {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let text = text.strip_suffix('.').unwrap_or(text);
        let labels = if text.is_empty() {
            Vec::new()
        } else {
            text.split('.').map(|s| s.as_bytes().to_vec()).collect()
        };
        let name = Self(labels);
        name.check()?;
        Ok(name)
    }

    pub fn check(&self) -> Result<(), Error> {
        let mut size = 1usize;
        for label in &self.0 {
            if label.is_empty() || label.len() > 63 {
                return Err(Error::Name);
            }
            size += label.len() + 1;
        }
        if size > 255 { Err(Error::Name) } else { Ok(()) }
    }

    pub fn eq_dns(&self, other: &Self) -> bool {
        // RFC 4343: compare ASCII letters without changing the original case.
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn within(&self, zone: &Self) -> bool {
        self.0.len() >= zone.0.len()
            && self.0[self.0.len() - zone.0.len()..]
                .iter()
                .zip(&zone.0)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn below(&self, parent: &Self) -> bool {
        self.0.len() > parent.0.len() && self.within(parent)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Short,
    Name,
    Pointer,
    Record,
    Trailing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn read(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < 12 {
            return Err(Error::Short);
        }
        Ok(Self {
            id: u16::from_be_bytes([buf[0], buf[1]]),
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            qd: u16::from_be_bytes([buf[4], buf[5]]),
            an: u16::from_be_bytes([buf[6], buf[7]]),
            ns: u16::from_be_bytes([buf[8], buf[9]]),
            ar: u16::from_be_bytes([buf[10], buf[11]]),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for x in [self.id, self.flags, self.qd, self.an, self.ns, self.ar] {
            out.extend(x.to_be_bytes());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub kind: u16,
    pub class: u16,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Name(Name),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Txt(Vec<Vec<u8>>),
    Caa {
        flags: u8,
        tag: Vec<u8>,
        value: Vec<u8>,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Opt(Vec<u8>),
    Raw(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Data,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

pub fn name(buf: &[u8], pos: &mut usize) -> Result<Name, Error> {
    let mut at = *pos;
    let mut jumped = false;
    let mut hops = 0;
    let mut size = 1usize;
    let mut labels = Vec::new();
    loop {
        let len = *buf.get(at).ok_or(Error::Short)?;
        if len & 0xc0 == 0xc0 {
            let lo = *buf.get(at + 1).ok_or(Error::Short)?;
            let target = ((usize::from(len & 0x3f)) << 8) | usize::from(lo);
            if target >= at || hops >= 16 {
                return Err(Error::Pointer);
            }
            if !jumped {
                *pos = at + 2;
                jumped = true;
            }
            at = target;
            hops += 1;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(Error::Name);
        }
        at += 1;
        if len == 0 {
            if !jumped {
                *pos = at;
            }
            return Ok(Name(labels));
        }
        let end = at.checked_add(usize::from(len)).ok_or(Error::Short)?;
        let label = buf.get(at..end).ok_or(Error::Short)?;
        size += label.len() + 1;
        if size > 255 {
            return Err(Error::Name);
        }
        labels.push(label.to_vec());
        at = end;
    }
}

pub fn put_name(out: &mut Vec<u8>, name: &Name) -> Result<(), Error> {
    name.check()?;
    for label in &name.0 {
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
    Ok(())
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], Error> {
    let end = pos.checked_add(len).ok_or(Error::Short)?;
    let part = buf.get(*pos..end).ok_or(Error::Short)?;
    *pos = end;
    Ok(part)
}
fn u16_at(buf: &[u8], pos: &mut usize) -> Result<u16, Error> {
    let x = take(buf, pos, 2)?;
    Ok(u16::from_be_bytes([x[0], x[1]]))
}
fn u32_at(buf: &[u8], pos: &mut usize) -> Result<u32, Error> {
    let x = take(buf, pos, 4)?;
    Ok(u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}

pub fn question(buf: &[u8], pos: &mut usize) -> Result<Question, Error> {
    let start = *pos;
    let n = name(buf, pos)?;
    let kind = u16_at(buf, pos)?;
    let class = u16_at(buf, pos)?;
    Ok(Question {
        name: n,
        kind,
        class,
        raw: buf[start..*pos].to_vec(),
    })
}

pub fn record(buf: &[u8], pos: &mut usize) -> Result<Record, Error> {
    let n = name(buf, pos)?;
    let kind = u16_at(buf, pos)?;
    let class = u16_at(buf, pos)?;
    let ttl = u32_at(buf, pos)?;
    let len = usize::from(u16_at(buf, pos)?);
    let end = pos.checked_add(len).ok_or(Error::Short)?;
    if end > buf.len() {
        return Err(Error::Short);
    }
    let start = *pos;
    let data = match kind {
        A if len == 4 => Data::A(Ipv4Addr::new(
            buf[start],
            buf[start + 1],
            buf[start + 2],
            buf[start + 3],
        )),
        AAAA if len == 16 => Data::AAAA(Ipv6Addr::from(
            <[u8; 16]>::try_from(&buf[start..end]).map_err(|_| Error::Record)?,
        )),
        NS | CNAME => {
            let x = name(buf, pos)?;
            if *pos != end {
                return Err(Error::Record);
            }
            Data::Name(x)
        }
        SOA => {
            let mname = name(buf, pos)?;
            let rname = name(buf, pos)?;
            let serial = u32_at(buf, pos)?;
            let refresh = u32_at(buf, pos)?;
            let retry = u32_at(buf, pos)?;
            let expire = u32_at(buf, pos)?;
            let minimum = u32_at(buf, pos)?;
            if *pos != end {
                return Err(Error::Record);
            }
            Data::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }
        }
        TXT => {
            let mut values = Vec::new();
            while *pos < end {
                let n = usize::from(buf[*pos]);
                *pos += 1;
                if *pos + n > end {
                    return Err(Error::Record);
                }
                values.push(buf[*pos..*pos + n].to_vec());
                *pos += n;
            }
            Data::Txt(values)
        }
        CAA if len >= 2 => {
            let flags = buf[start];
            let tag_len = usize::from(buf[start + 1]);
            if tag_len == 0 || 2 + tag_len > len {
                return Err(Error::Record);
            }
            Data::Caa {
                flags,
                tag: buf[start + 2..start + 2 + tag_len].to_vec(),
                value: buf[start + 2 + tag_len..end].to_vec(),
            }
        }
        DS if len >= 4 => Data::Ds {
            key_tag: u16::from_be_bytes([buf[start], buf[start + 1]]),
            algorithm: buf[start + 2],
            digest_type: buf[start + 3],
            digest: buf[start + 4..end].to_vec(),
        },
        OPT => Data::Opt(buf[start..end].to_vec()),
        A | AAAA | CAA | DS => return Err(Error::Record),
        _ => Data::Raw(buf[start..end].to_vec()),
    };
    *pos = end;
    Ok(Record {
        name: n,
        kind,
        class,
        ttl,
        data,
    })
}

pub fn parse(buf: &[u8]) -> Result<Message, Error> {
    let header = Header::read(buf)?;
    let mut pos = 12;
    let mut questions = Vec::new();
    let mut answers = Vec::new();
    let mut authority = Vec::new();
    let mut additional = Vec::new();
    // Each item consumes at least four bytes; reject impossible counts before allocating.
    if usize::from(header.qd)
        + usize::from(header.an)
        + usize::from(header.ns)
        + usize::from(header.ar)
        > buf.len() / 4
    {
        return Err(Error::Short);
    }
    for _ in 0..header.qd {
        questions.push(question(buf, &mut pos)?);
    }
    for _ in 0..header.an {
        answers.push(record(buf, &mut pos)?);
    }
    for _ in 0..header.ns {
        authority.push(record(buf, &mut pos)?);
    }
    for _ in 0..header.ar {
        additional.push(record(buf, &mut pos)?);
    }
    if pos != buf.len() {
        return Err(Error::Trailing);
    }
    Ok(Message {
        header,
        questions,
        answers,
        authority,
        additional,
    })
}

pub fn put_record(out: &mut Vec<u8>, rr: &Record, question: Option<&Name>) -> Result<(), Error> {
    if question.is_some_and(|q| rr.name.eq_dns(q)) {
        out.extend([0xc0, 0x0c]);
    } else {
        put_name(out, &rr.name)?;
    }
    out.extend(rr.kind.to_be_bytes());
    out.extend(rr.class.to_be_bytes());
    out.extend(rr.ttl.to_be_bytes());
    let len_at = out.len();
    out.extend([0, 0]);
    let start = out.len();
    match &rr.data {
        Data::A(ip) => out.extend(ip.octets()),
        Data::AAAA(ip) => out.extend(ip.octets()),
        Data::Name(n) => put_name(out, n)?,
        Data::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            put_name(out, mname)?;
            put_name(out, rname)?;
            for x in [serial, refresh, retry, expire, minimum] {
                out.extend(x.to_be_bytes());
            }
        }
        Data::Txt(values) => {
            for v in values {
                for chunk in v.chunks(255) {
                    out.push(chunk.len() as u8);
                    out.extend(chunk);
                }
                if v.is_empty() {
                    out.push(0);
                }
            }
        }
        Data::Caa { flags, tag, value } => {
            if tag.len() > 255 {
                return Err(Error::Record);
            }
            out.push(*flags);
            out.push(tag.len() as u8);
            out.extend(tag);
            out.extend(value);
        }
        Data::Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } => {
            out.extend(key_tag.to_be_bytes());
            out.push(*algorithm);
            out.push(*digest_type);
            out.extend(digest);
        }
        Data::Opt(v) | Data::Raw(v) => out.extend(v),
    }
    let len = u16::try_from(out.len() - start).map_err(|_| Error::Record)?;
    out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;
