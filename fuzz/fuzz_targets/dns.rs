//! DNS queries from anyone on the internet to the `acme_dns` zone (caph-dns
//! `wire`, `answer`), over UDP and TCP: never a panic, and every reply we
//! send parses and answers the query's ID.
#![no_main]

use std::sync::LazyLock;

use caph_dns::{
    answer::{Zone, answer},
    wire::{self, Name},
};
use libfuzzer_sys::fuzz_target;

static ZONE: LazyLock<Zone> = LazyLock::new(|| {
    let name = |text: &str| Name::parse(text).unwrap();
    Zone::new(
        name("acme.test"),
        name("acme-ns.test"),
        name("hostmaster.acme.test"),
        vec![name("example.com.acme.test"), name("a.b.acme.test")],
    )
    .unwrap()
});

fuzz_target!(|data: &[u8]| {
    let _ = wire::parse(data);
    let txt = |name: &Name| {
        if name.0.len() == 4 {
            vec![b"a-dns-01-value".to_vec(), vec![b'x'; 300]]
        } else {
            Vec::new()
        }
    };
    for tcp in [false, true] {
        let Some(reply) = answer(data, &ZONE, &txt, tcp) else {
            continue;
        };
        let parsed = wire::parse(&reply).expect("our replies parse");
        assert_eq!(parsed.header.id, u16::from_be_bytes([data[0], data[1]]));
        assert!(parsed.header.flags & 0x8000 != 0, "a reply sets QR");
        assert!(reply.len() <= 65_535);
    }
});
