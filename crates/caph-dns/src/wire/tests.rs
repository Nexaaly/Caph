//! Wire-format and malformed-input regressions.

use super::*;
#[test]
fn backward_pointer_decodes() {
    let b = [1, b'a', 0, 0xc0, 0];
    let mut p = 3;
    assert_eq!(name(&b, &mut p).unwrap(), Name::parse("a").unwrap());
    assert_eq!(p, 5);
}
#[test]
fn pointer_loop_is_rejected() {
    let b = [0xc0, 0];
    let mut p = 0;
    assert_eq!(name(&b, &mut p), Err(Error::Pointer));
}
#[test]
fn forward_pointer_is_rejected() {
    let b = [0xc0, 2, 0];
    let mut p = 0;
    assert_eq!(name(&b, &mut p), Err(Error::Pointer));
}
#[test]
fn pointer_hop_limit_is_enforced() {
    let mut b = vec![0];
    for _ in 0..17 {
        let at = b.len();
        b.extend([0xc0, (if at == 1 { 0 } else { at - 2 }) as u8]);
    }
    let mut p = b.len() - 2;
    assert_eq!(name(&b, &mut p), Err(Error::Pointer));
}
#[test]
fn overlong_label_and_name_are_rejected() {
    assert_eq!(Name::parse(&"x".repeat(64)), Err(Error::Name));
    assert_eq!(
        Name::parse(&vec!["x".repeat(63); 4].join(".")),
        Err(Error::Name)
    );
}

#[test]
fn repeated_trailing_dot_is_rejected() {
    assert_eq!(Name::parse("acme.test.."), Err(Error::Name));
}
#[test]
fn truncated_record_is_rejected() {
    let b = [0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127];
    let mut p = 0;
    assert_eq!(record(&b, &mut p), Err(Error::Short));
}
#[test]
fn ascii_case_fold_preserves_original() {
    let a = Name::parse("ExAmPlE.oRg").unwrap();
    let b = Name::parse("example.org").unwrap();
    assert!(a.eq_dns(&b));
    assert_eq!(a.0[0], b"ExAmPlE");
}
#[test]
fn typed_records_round_trip() {
    let n = Name::parse("acme.test").unwrap();
    let records = [
        Record {
            name: n.clone(),
            kind: A,
            class: 1,
            ttl: 1,
            data: Data::A(Ipv4Addr::LOCALHOST),
        },
        Record {
            name: n.clone(),
            kind: AAAA,
            class: 1,
            ttl: 1,
            data: Data::AAAA(Ipv6Addr::LOCALHOST),
        },
        Record {
            name: n.clone(),
            kind: CNAME,
            class: 1,
            ttl: 1,
            data: Data::Name(Name::parse("other.test").unwrap()),
        },
        Record {
            name: n.clone(),
            kind: CAA,
            class: 1,
            ttl: 1,
            data: Data::Caa {
                flags: 0,
                tag: b"issue".to_vec(),
                value: b"ca.test".to_vec(),
            },
        },
        Record {
            name: n.clone(),
            kind: DS,
            class: 1,
            ttl: 1,
            data: Data::Ds {
                key_tag: 5,
                algorithm: 8,
                digest_type: 2,
                digest: vec![1; 32],
            },
        },
        Record {
            name: n.clone(),
            kind: 999,
            class: 1,
            ttl: 1,
            data: Data::Raw(vec![1, 2, 3]),
        },
    ];
    for rr in records {
        let mut b = Vec::new();
        put_record(&mut b, &rr, None).unwrap();
        let mut p = 0;
        assert_eq!(record(&b, &mut p).unwrap(), rr);
        assert_eq!(p, b.len());
    }
}
#[test]
fn random_and_mutated_messages_never_panic() {
    let apex = Name::parse("acme.test").unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut base = Vec::new();
    Header {
        id: 1,
        flags: 0,
        qd: 1,
        an: 0,
        ns: 0,
        ar: 0,
    }
    .write(&mut base);
    put_name(&mut base, &apex).unwrap();
    base.extend(TXT.to_be_bytes());
    base.extend(1u16.to_be_bytes());
    for len in 0..4096 {
        let mut b = if len % 2 == 0 {
            vec![0; len]
        } else {
            base.clone()
        };
        for x in &mut b {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if len % 2 == 0 || seed & 7 == 0 {
                *x = seed as u8;
            }
        }
        let result = std::panic::catch_unwind(|| parse(&b));
        assert!(result.is_ok(), "len={len}");
    }
}

#[test]
fn names_display_escaped_so_answers_cannot_fake_labels_or_control_a_terminal() {
    let name = Name(vec![b"a.b".to_vec(), b"x\x1b[2J".to_vec(), b"*".to_vec()]);
    assert_eq!(name.to_string(), "a\\046b.x\\027\\0912J.*");
    assert_eq!(
        Name::parse("Www.Example.com.").unwrap().to_string(),
        "Www.Example.com"
    );
}
