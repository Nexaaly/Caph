//! Real dig exercises DNS wire responses over both transports.
mod common;
use caph_dns::{
    resolve::{Outcome, Resolver},
    wire::{self, Data, Name},
};

#[test]
fn dig_authoritative_zone() {
    if !common::have("dig") {
        common::skip("dig is unavailable");
        return;
    }
    common::block_on(async {
        let server = common::start(false).await;
        let addr = server.address;
        let txt = common::dig(
            addr,
            &[
                "ExAmPlE.oRg.acme.test",
                "TXT",
                "+norec",
                "+noall",
                "+question",
                "+answer",
                "+comments",
            ],
        )
        .await;
        let text = String::from_utf8_lossy(&txt.stdout);
        assert!(
            txt.status.success() && text.contains("dns01-proof") && text.contains("ExAmPlE.oRg"),
            "{text}"
        );
        assert!(text.contains(" aa ") || text.contains(" aa;"), "{text}");
        let ent = common::dig(
            addr,
            &[
                "org.acme.test",
                "TXT",
                "+norec",
                "+noall",
                "+comments",
                "+authority",
            ],
        )
        .await;
        let ent = String::from_utf8_lossy(&ent.stdout);
        assert!(ent.contains("NOERROR") && ent.contains("SOA"), "{ent}");
        let missing = common::dig(
            addr,
            &[
                "missing.acme.test",
                "TXT",
                "+norec",
                "+noall",
                "+comments",
                "+authority",
            ],
        )
        .await;
        let missing = String::from_utf8_lossy(&missing.stdout);
        assert!(
            missing.contains("NXDOMAIN") && missing.contains("SOA"),
            "{missing}"
        );
        let outside =
            common::dig(addr, &["else.test", "TXT", "+norec", "+noall", "+comments"]).await;
        assert!(String::from_utf8_lossy(&outside.stdout).contains("REFUSED"));
        let any = common::dig(addr, &["acme.test", "ANY", "+norec", "+noall", "+answer"]).await;
        let any = String::from_utf8_lossy(&any.stdout);
        // dig separates columns with tabs. RFC 8482: ANY gets the SOA alone.
        assert!(any.contains("\tSOA\t") && !any.contains("\tNS\t"), "{any}");
        let tcp = common::dig(
            addr,
            &["example.org.acme.test", "TXT", "+norec", "+tcp", "+short"],
        )
        .await;
        assert!(String::from_utf8_lossy(&tcp.stdout).contains("dns01-proof"));
        let axfr = common::dig(addr, &["acme.test", "AXFR", "+norec", "+tcp"]).await;
        let axfr = format!(
            "{}{}",
            String::from_utf8_lossy(&axfr.stdout),
            String::from_utf8_lossy(&axfr.stderr)
        );
        assert!(
            axfr.contains("REFUSED") || axfr.contains("Transfer failed"),
            "{axfr}"
        );
        let badvers = common::dig(
            addr,
            &[
                "acme.test",
                "SOA",
                "+norec",
                "+edns=1",
                "+noall",
                "+comments",
            ],
        )
        .await;
        assert!(
            String::from_utf8_lossy(&badvers.stdout).contains("BADVERS"),
            "{}",
            String::from_utf8_lossy(&badvers.stdout)
        );
        let resolver = Resolver::new(vec![addr]);
        let owner = Name::parse("example.org.acme.test").unwrap();
        let found = resolver
            .lookup(&owner, wire::TXT, Some(addr))
            .await
            .unwrap();
        assert!(
            matches!(found,Outcome::Records(ref records) if records.iter().any(|r| matches!(&r.data,Data::Txt(v) if v==&vec![b"dns01-proof".to_vec()])))
        );
        assert_eq!(
            resolver
                .lookup(
                    &Name::parse("org.acme.test").unwrap(),
                    wire::TXT,
                    Some(addr)
                )
                .await
                .unwrap(),
            Outcome::NoData
        );
        assert_eq!(
            resolver
                .lookup(
                    &Name::parse("missing.acme.test").unwrap(),
                    wire::TXT,
                    Some(addr)
                )
                .await
                .unwrap(),
            Outcome::NxDomain
        );
        drop(server);
    });
}

#[test]
fn dig_truncates_small_udp_and_tcp_retries() {
    if !common::have("dig") {
        common::skip("dig is unavailable");
        return;
    }
    common::block_on(async {
        let server = common::start(true).await;
        let udp = common::dig(
            server.address,
            &[
                "example.org.acme.test",
                "TXT",
                "+norec",
                "+bufsize=512",
                "+ignore",
                "+noall",
                "+comments",
            ],
        )
        .await;
        let text = String::from_utf8_lossy(&udp.stdout);
        assert!(text.contains(" tc ") || text.contains(" tc;"), "{text}");
        let tcp = common::dig(
            server.address,
            &[
                "example.org.acme.test",
                "TXT",
                "+norec",
                "+tcp",
                "+noall",
                "+answer",
            ],
        )
        .await;
        assert!(String::from_utf8_lossy(&tcp.stdout).matches("TXT").count() >= 8);
        let resolver = Resolver::new(vec![server.address]);
        let result = resolver
            .lookup(
                &Name::parse("example.org.acme.test").unwrap(),
                wire::TXT,
                Some(server.address),
            )
            .await
            .unwrap();
        assert!(
            matches!(result,Outcome::Records(records) if records.len()==8),
            "TCP fallback did not return all TXT values"
        );
    });
}
