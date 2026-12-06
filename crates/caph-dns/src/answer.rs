//! Authoritative policy for a delegated ACME zone. Every in-zone reply has
//! AA, and negative replies include the zone SOA for one-second caching.

use crate::wire::{self, Data, Header, Name, Record};
use caph_obs::trace::{Blame, anomaly};

#[derive(Clone, Debug)]
pub struct Zone {
    pub apex: Name,
    pub ns: Name,
    pub mailbox: Name,
    pub serial: u32,
    /// Published owner names; needed to distinguish empty non-terminals from NXDOMAIN.
    pub txt_names: Vec<Name>,
}

impl Zone {
    pub fn new(
        apex: Name,
        ns: Name,
        mailbox: Name,
        txt_names: Vec<Name>,
    ) -> Result<Self, wire::Error> {
        apex.check()?;
        ns.check()?;
        mailbox.check()?;
        if txt_names
            .iter()
            .any(|n| n.check().is_err() || !n.below(&apex))
        {
            return Err(wire::Error::Name);
        }
        Ok(Self {
            apex,
            ns,
            mailbox,
            serial: 1,
            txt_names,
        })
    }

    fn soa(&self) -> Record {
        // RFC 2308 section 4: negative-cache TTL is min(SOA TTL, MINIMUM).
        Record {
            name: self.apex.clone(),
            kind: wire::SOA,
            class: 1,
            ttl: 1,
            data: Data::Soa {
                mname: self.ns.clone(),
                rname: self.mailbox.clone(),
                serial: self.serial,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 1,
            },
        }
    }
}

fn malformed() {
    anomaly(
        Blame::Peer,
        "dns malformed query",
        "malformed DNS query",
        None,
    );
}

/// Answers one DNS query. `tcp` removes the UDP size limit; the caller still
/// bounds TCP input. `txt` returns all values at a published owner name.
pub fn answer(
    query: &[u8],
    zone: &Zone,
    txt: &dyn Fn(&Name) -> Vec<Vec<u8>>,
    tcp: bool,
) -> Option<Vec<u8>> {
    let h = match Header::read(query) {
        Ok(h) => h,
        Err(_) => {
            malformed();
            return None;
        }
    };
    if h.flags & 0x8000 != 0 {
        return None;
    }
    let msg = match wire::parse(query) {
        Ok(m) => m,
        Err(_) => {
            malformed();
            return formerr(&h, None);
        }
    };
    let q = msg.questions.first();
    // RFC 1035 section 4.1.4 lets any name end in a pointer, but the only
    // bytes before a question are the header, and our reply's header differs
    // from the query's: echoed verbatim, the pointer would name something
    // else. Like NSD and Knot, refuse such a question and do not echo it.
    let compressed = q.is_some_and(|q| uses_pointer(&q.raw));
    // RD and CD are copied (RFC 1035 section 4.1.1, RFC 4035 section 3.1.6);
    // AD stays clear, since the zone is unsigned.
    let rd = h.flags & 0x0100;
    let cd = h.flags & 0x0010;
    let mut rcode = 0u16;
    let mut aa = false;
    let mut answers = Vec::new();
    let mut authority = Vec::new();
    let mut edns_size = None;
    let mut badvers = false;
    let opt = msg
        .additional
        .iter()
        .filter(|r| r.kind == wire::OPT)
        .collect::<Vec<_>>();
    let malformed_opt = opt.len() > 1
        || msg.additional.len() != opt.len()
        || opt.iter().any(|r| {
            if !r.name.0.is_empty() || !matches!(r.data, Data::Opt(_)) {
                return true;
            }
            let Data::Opt(bytes) = &r.data else {
                return true;
            };
            let mut at = 0;
            while at < bytes.len() {
                if bytes.len() - at < 4 {
                    return true;
                }
                let len = u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]) as usize;
                at += 4;
                if bytes.len() - at < len {
                    return true;
                }
                at += len;
            }
            false
        });
    if let Some(opt) = opt.first() {
        edns_size = Some(usize::from(opt.class).max(512));
        badvers = (opt.ttl >> 16) & 0xff != 0;
    }
    if h.qd != 1
        || compressed
        || !msg.answers.is_empty()
        || !msg.authority.is_empty()
        || malformed_opt
    {
        malformed();
        rcode = 1;
    } else if (h.flags >> 11) & 0xf != 0 {
        rcode = 4;
    } else if badvers {
        // RFC 6891 section 6.1.3: BADVERS is extended RCODE 16 in OPT.
        rcode = 16;
    } else if let Some(q) = q {
        if !q.name.within(&zone.apex) || q.class != 1 {
            rcode = 5;
        } else {
            aa = true;
            if q.kind == 251 || q.kind == 252 {
                rcode = 5;
            } else if q.name.eq_dns(&zone.apex) {
                if q.kind == wire::SOA || q.kind == wire::ANY {
                    answers.push(zone.soa());
                } else if q.kind == wire::NS {
                    answers.push(Record {
                        name: zone.apex.clone(),
                        kind: wire::NS,
                        class: 1,
                        ttl: 1,
                        data: Data::Name(zone.ns.clone()),
                    });
                } else {
                    authority.push(zone.soa());
                }
            } else if zone.txt_names.iter().any(|n| n.eq_dns(&q.name)) {
                if q.kind == wire::TXT {
                    for value in txt(&q.name) {
                        answers.push(Record {
                            name: q.name.clone(),
                            kind: wire::TXT,
                            class: 1,
                            ttl: 1,
                            data: Data::Txt(vec![value]),
                        });
                    }
                }
                if answers.is_empty() {
                    authority.push(zone.soa());
                }
            } else if zone.txt_names.iter().any(|n| n.below(&q.name)) {
                // RFC 8020 section 2 and RFC 9156: a descendant proves this
                // empty non-terminal exists, even when it has no RRset.
                authority.push(zone.soa());
            } else {
                rcode = 3;
                authority.push(zone.soa());
            }
        }
    }
    let echo = h.qd == 1 && !compressed;
    let qraw = if echo {
        q.map(|x| x.raw.as_slice())
    } else {
        None
    };
    let qname = if echo { q.map(|x| &x.name) } else { None };
    let mut out = Vec::with_capacity(512);
    let response = Header {
        id: h.id,
        flags: 0x8000 | rd | cd | if aa { 0x0400 } else { 0 } | (rcode & 0xf),
        qd: u16::from(qraw.is_some()),
        an: answers.len() as u16,
        ns: authority.len() as u16,
        ar: u16::from(edns_size.is_some()),
    };
    response.write(&mut out);
    if let Some(raw) = qraw {
        out.extend(raw);
    }
    for rr in answers.iter().chain(&authority) {
        if wire::put_record(&mut out, rr, qname).is_err() {
            return None;
        }
    }
    if edns_size.is_some() {
        wire::put_record(
            &mut out,
            &Record {
                name: Name(Vec::new()),
                kind: wire::OPT,
                class: 1232,
                ttl: if rcode == 16 { 1 << 24 } else { 0 },
                data: Data::Opt(Vec::new()),
            },
            None,
        )
        .ok()?;
    }
    let limit = if tcp {
        65535
    } else {
        edns_size.unwrap_or(512).min(1232)
    };
    if out.len() > limit {
        // RFC 1035 section 4.1.1: TC tells the resolver to retry via TCP.
        let mut short = Vec::new();
        Header {
            flags: response.flags | 0x0200,
            an: 0,
            ns: 0,
            ar: 0,
            ..response
        }
        .write(&mut short);
        if let Some(raw) = qraw {
            short.extend(raw);
        }
        return Some(short);
    }
    Some(out)
}

/// Whether a parsed question's name is written with a compression pointer
/// rather than as plain labels.
fn uses_pointer(raw: &[u8]) -> bool {
    let mut at = 0;
    while let Some(&len) = raw.get(at) {
        if len == 0 {
            return false;
        }
        if len & 0xc0 != 0 {
            return true;
        }
        at += 1 + usize::from(len);
    }
    true
}

fn formerr(h: &Header, question: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    Header {
        id: h.id,
        flags: 0x8000 | (h.flags & 0x0100) | 1,
        qd: u16::from(question.is_some()),
        an: 0,
        ns: 0,
        ar: 0,
    }
    .write(&mut out);
    if let Some(q) = question {
        out.extend(q);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn zone() -> Zone {
        Zone::new(
            Name::parse("acme.test").unwrap(),
            Name::parse("ns.example").unwrap(),
            Name::parse("hostmaster.acme.test").unwrap(),
            vec![Name::parse("example.org.acme.test").unwrap()],
        )
        .unwrap()
    }
    fn query(n: &str, kind: u16, flags: u16, opt: Option<u32>) -> Vec<u8> {
        let mut b = Vec::new();
        Header {
            id: 42,
            flags,
            qd: 1,
            an: 0,
            ns: 0,
            ar: u16::from(opt.is_some()),
        }
        .write(&mut b);
        wire::put_name(&mut b, &Name::parse(n).unwrap()).unwrap();
        b.extend(kind.to_be_bytes());
        b.extend(1u16.to_be_bytes());
        if let Some(ttl) = opt {
            wire::put_record(
                &mut b,
                &Record {
                    name: Name(vec![]),
                    kind: wire::OPT,
                    class: 1232,
                    ttl,
                    data: Data::Opt(vec![]),
                },
                None,
            )
            .unwrap();
        }
        b
    }
    fn ask(n: &str, kind: u16) -> wire::Message {
        wire::parse(
            &answer(
                &query(n, kind, 0x0100, None),
                &zone(),
                &|_| vec![b"proof".to_vec()],
                false,
            )
            .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn in_zone_answers_are_authoritative() {
        for n in ["acme.test", "org.acme.test", "missing.acme.test"] {
            assert_ne!(ask(n, wire::TXT).header.flags & 0x0400, 0);
        }
    }
    #[test]
    fn empty_non_terminal_is_nodata() {
        let m = ask("org.acme.test", wire::TXT);
        assert_eq!(m.header.flags & 15, 0);
        assert!(m.answers.is_empty());
        assert_eq!(m.authority[0].kind, wire::SOA);
    }
    #[test]
    fn negative_answers_have_one_second_soa() {
        for n in ["missing.acme.test", "org.acme.test"] {
            let m = ask(n, wire::TXT);
            assert_eq!(m.authority[0].ttl, 1);
            assert!(matches!(m.authority[0].data, Data::Soa { minimum: 1, .. }));
        }
    }
    #[test]
    fn apex_soa_ns_and_any() {
        assert_eq!(ask("acme.test", wire::SOA).answers[0].kind, wire::SOA);
        assert_eq!(ask("acme.test", wire::NS).answers[0].kind, wire::NS);
        let m = ask("acme.test", wire::ANY);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].kind, wire::SOA);
    }
    #[test]
    fn transfers_are_refused() {
        for kind in [251, 252] {
            assert_eq!(ask("acme.test", kind).header.flags & 15, 5);
        }
    }
    #[test]
    fn published_txt_has_every_value() {
        let b = answer(
            &query("example.org.acme.test", wire::TXT, 0, None),
            &zone(),
            &|_| vec![b"one".to_vec(), b"two".to_vec()],
            false,
        )
        .unwrap();
        assert_eq!(wire::parse(&b).unwrap().answers.len(), 2);
    }
    #[test]
    fn out_of_zone_is_not_authoritative() {
        let m = ask("else.test", wire::TXT);
        assert_eq!(m.header.flags & 15, 5);
        assert_eq!(m.header.flags & 0x0400, 0);
    }
    #[test]
    fn ad_cd_and_z_bits_in_queries_are_accepted() {
        // dig sets AD in every query (RFC 6840 section 5.7) and validating
        // resolvers set CD: neither may turn an answer into FORMERR.
        for bits in [0x0020, 0x0010, 0x0040, 0x0070] {
            let m = wire::parse(
                &answer(
                    &query("example.org.acme.test", wire::TXT, 0x0100 | bits, None),
                    &zone(),
                    &|_| vec![b"proof".to_vec()],
                    false,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(m.header.flags & 15, 0, "bits {bits:#x}");
            assert_eq!(m.answers.len(), 1, "bits {bits:#x}");
            assert_eq!(m.header.flags & 0x0020, 0, "AD is never set");
            assert_eq!(m.header.flags & 0x0010, bits & 0x0010, "CD is copied");
        }
    }

    #[test]
    fn opcode_notimp_and_qdcount_formerr() {
        assert_eq!(
            wire::parse(
                &answer(
                    &query("acme.test", wire::SOA, 0x0800, None),
                    &zone(),
                    &|_| vec![],
                    false
                )
                .unwrap()
            )
            .unwrap()
            .header
            .flags
                & 15,
            4
        );
        let mut q = query("acme.test", wire::SOA, 0, None);
        q[4] = 0;
        q[5] = 0;
        assert_eq!(
            Header::read(&answer(&q, &zone(), &|_| vec![], false).unwrap())
                .unwrap()
                .flags
                & 15,
            1
        );
    }
    #[test]
    fn edns_badvers_and_malformed_opt() {
        let b = answer(
            &query("acme.test", wire::SOA, 0, Some(1 << 16)),
            &zone(),
            &|_| vec![],
            false,
        )
        .unwrap();
        let m = wire::parse(&b).unwrap();
        assert_eq!(m.additional[0].ttl >> 24, 1);
        let mut q = query("acme.test", wire::SOA, 0, Some(0));
        q.extend([0]);
        assert_eq!(
            Header::read(&answer(&q, &zone(), &|_| vec![], false).unwrap())
                .unwrap()
                .flags
                & 15,
            1
        );
    }
    #[test]
    fn responses_are_dropped() {
        assert!(
            answer(
                &query("acme.test", wire::SOA, 0x8000, None),
                &zone(),
                &|_| vec![],
                false
            )
            .is_none()
        );
    }
    #[test]
    fn rd_echoed_ra_clear_and_question_case_preserved() {
        let q = query("ExAmPlE.oRg.acme.test", wire::TXT, 0x0100, None);
        let b = answer(&q, &zone(), &|_| vec![b"x".to_vec()], false).unwrap();
        assert_eq!(Header::read(&b).unwrap().flags & 0x0180, 0x0100);
        assert_eq!(&b[12..12 + q.len() - 12], &q[12..]);
        assert_eq!(&b[q.len()..q.len() + 2], &[0xc0, 0x0c]);
    }
    #[test]
    fn compressed_question_names_are_formerr_without_echo() {
        // "acme.test" whose root is a pointer to the query's ARCOUNT low
        // byte (0): parseable, and in our zone, yet refused all the same.
        let mut q = query("acme.test", wire::SOA, 0, None);
        let root = q.len() - 5;
        assert_eq!(q[root], 0);
        q.splice(root..=root, [0xc0, 0x0b]);
        assert_eq!(
            wire::parse(&q).unwrap().questions[0].name.to_string(),
            "acme.test"
        );
        // Found by fuzzing: a pointer into the flags, which differ in the reply.
        let flags = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x65,
            0x78, 0xa1, 0x27, 0x34, 0x01, 0x02, 0xc0, 0x02, 0x00, 0x00, 0x07, 0x00,
        ];
        for query in [&q[..], &flags[..]] {
            for tcp in [false, true] {
                let b = answer(query, &zone(), &|_| vec![], tcp).unwrap();
                let m = wire::parse(&b).unwrap();
                assert_eq!(m.header.flags & 15, 1);
                assert!(m.questions.is_empty());
            }
        }
    }
    #[test]
    fn udp_truncates_to_question() {
        let b = answer(
            &query("example.org.acme.test", wire::TXT, 0, None),
            &zone(),
            &|_| vec![vec![b'x'; 300]; 4],
            false,
        )
        .unwrap();
        let m = wire::parse(&b).unwrap();
        assert_ne!(m.header.flags & 0x0200, 0);
        assert!(m.answers.is_empty());
    }
    #[test]
    fn mutated_queries_never_panic() {
        let zone = zone();
        let base = query("example.org.acme.test", wire::TXT, 0, Some(0));
        let mut seed = 0x1020_3040_5060_7080u64;
        for n in 0..4096 {
            let mut bytes = if n % 2 == 0 {
                vec![0; n % 512]
            } else {
                base.clone()
            };
            for b in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                if seed & 7 == 0 {
                    *b = seed as u8;
                }
            }
            assert!(
                std::panic::catch_unwind(|| answer(&bytes, &zone, &|_| vec![], false)).is_ok(),
                "case {n}"
            );
        }
    }
}
