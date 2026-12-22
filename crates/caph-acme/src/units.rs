//! Which certificates to hold for the managed names, when DNS-01 is on:
//! pure functions over names, readiness and stored certificates.
//!
//! A name's **base** is the domain whose `_acme-challenge` record proves it:
//! `*.x` has base `x`; an exact name has its parent as base when that parent
//! (or `*.parent`) is itself a managed site, since serving the parent proves
//! the operator owns it and the base can never be a public suffix; otherwise
//! the name is its own base. Adding names never moves another name's base.
//!
//! A **wildcard unit** `W(b)` = `[b, *.b]` (`b` only when it is managed and
//! its own base) exists for every base with something under it: a child
//! name, a `*.b` site, or `b` in `acme_dns { wildcard }`. It is validated
//! over DNS-01 (RFC 8555 section 7.1.3: wildcards require it). Every managed
//! exact name also has an **exact unit**, which is **dormant**, never issued
//! and never checked, while `W(base)` covers it and either the base is ready
//! for DNS-01 or `W`'s certificate covers it and is before 5/6 of its
//! lifetime. So a name moves to the wildcard at once, and moves back to its
//! own certificate only late in the wildcard's life: a readiness blip changes
//! nothing and no certificate is ordered twice.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::SystemTime,
};

use caph_tls::x509::CertInfo;

/// Past this point of a wildcard certificate's life, a name it covers gets
/// its own certificate again if the base stopped being ready.
pub(crate) const DORMANT_UNTIL: f64 = 5.0 / 6.0;

/// The base of a managed `name` among `managed` (every managed name, `*.x`
/// entries included).
pub(crate) fn base(name: &str, managed: &BTreeSet<String>) -> String {
    if let Some(suffix) = name.strip_prefix("*.") {
        return suffix.to_owned();
    }
    if let Some((_, parent)) = name.split_once('.')
        && (managed.contains(parent) || managed.contains(&format!("*.{parent}")))
    {
        return parent.to_owned();
    }
    name.to_owned()
}

/// Every base whose `_acme-challenge` record DNS-01 needs for `names` and
/// the `forced` wildcard bases: what `caph check` asks the operator for.
pub fn bases(names: &[String], forced: &[String]) -> BTreeSet<String> {
    let managed: BTreeSet<String> = names.iter().cloned().collect();
    names
        .iter()
        .map(|name| base(name, &managed))
        .chain(forced.iter().cloned())
        .collect()
}

/// Every base that actually gets a wildcard certificate unit `W(base)`.
pub fn wildcard_bases(names: &[String], forced: &[String]) -> BTreeSet<String> {
    Units::plan(names, forced).wildcards.into_keys().collect()
}

/// The certificates to hold, keyed by storage key: `*.b` for a wildcard
/// unit, the name for an exact one. Identifiers are in CSR order (the first
/// is the subject's common name).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Units {
    /// Base -> identifiers of `W(base)`.
    pub(crate) wildcards: BTreeMap<String, Vec<String>>,
    /// Managed exact names, each an exact unit.
    pub(crate) exacts: Vec<String>,
}

impl Units {
    /// The units for `names`; `forced` bases get a wildcard unit regardless.
    pub(crate) fn plan(names: &[String], forced: &[String]) -> Units {
        let managed: BTreeSet<String> = names.iter().cloned().collect();
        let mut units = Units::default();
        let add_wildcard = |b: &str, units: &mut Units| {
            units.wildcards.entry(b.to_owned()).or_insert_with(|| {
                let own = managed.contains(b) && base(b, &managed) == b;
                own.then(|| b.to_owned())
                    .into_iter()
                    .chain([format!("*.{b}")])
                    .collect()
            });
        };
        for name in &managed {
            let b = base(name, &managed);
            if name.starts_with("*.") || b != *name {
                add_wildcard(&b, &mut units);
            }
            if !name.starts_with("*.") {
                units.exacts.push(name.clone());
            }
        }
        for b in forced {
            add_wildcard(b, &mut units);
        }
        units
    }

    /// The storage key of the unit that covers `name` for `caph renew`:
    /// its exact unit unless `dormant` says the wildcard serves it.
    pub(crate) fn key_for(
        &self,
        name: &str,
        dormant: bool,
        managed: &BTreeSet<String>,
    ) -> Option<String> {
        if name.starts_with("*.") {
            return self
                .wildcards
                .contains_key(name.trim_start_matches("*."))
                .then(|| name.to_owned());
        }
        if dormant {
            return Some(wildcard_key(&base(name, managed)));
        }
        self.exacts
            .iter()
            .any(|n| n == name)
            .then(|| name.to_owned())
    }
}

pub(crate) fn wildcard_key(base: &str) -> String {
    format!("*.{base}")
}

/// Whether a certificate for `identifiers` (or with these SAN names) covers
/// `name` (RFC 6125 section 6.4.3: a wildcard matches exactly one label).
pub(crate) fn covers(identifiers: &[String], name: &str) -> bool {
    identifiers.iter().any(|id| {
        id == name
            || id.strip_prefix("*.").is_some_and(|suffix| {
                name.split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix)
            })
    })
}

/// Whether `name`'s exact unit rests, given its base's wildcard unit
/// (`wildcard`: its identifiers and current certificate, if the unit exists).
pub(crate) fn dormant(
    name: &str,
    base_ready: bool,
    wildcard: Option<(&[String], Option<&CertInfo>)>,
    now: SystemTime,
) -> bool {
    let Some((identifiers, cert)) = wildcard else {
        return false;
    };
    if !covers(identifiers, name) {
        return false;
    }
    base_ready
        || cert.is_some_and(|c| covers(&c.dns_names, name) && now < c.lifetime_point(DORMANT_UNTIL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_served_parent_is_the_base_and_never_a_public_suffix() {
        let managed: BTreeSet<String> = names(&[
            "example.org",
            "www.example.org",
            "app.example.org",
            "lone.example.com",
            "*.wild.net",
            "a.wild.net",
            "x.y.wild.net",
        ])
        .into_iter()
        .collect();
        assert_eq!(base("www.example.org", &managed), "example.org");
        assert_eq!(
            base("example.org", &managed),
            "example.org",
            "dk is never managed"
        );
        assert_eq!(base("lone.example.com", &managed), "lone.example.com");
        assert_eq!(base("*.wild.net", &managed), "wild.net");
        assert_eq!(
            base("a.wild.net", &managed),
            "wild.net",
            "*.wild.net proves wild.net"
        );
        assert_eq!(
            base("x.y.wild.net", &managed),
            "x.y.wild.net",
            "y.wild.net is not a site"
        );
    }

    #[test]
    fn units_for_a_company_site_a_lone_name_and_a_wildcard_site() {
        let units = Units::plan(
            &names(&[
                "example.org",
                "www.example.org",
                "c-acme.example.org",
                "lone.example.com",
                "*.wild.net",
            ]),
            &names(&["forced.org"]),
        );
        assert_eq!(
            units.wildcards["example.org"],
            names(&["example.org", "*.example.org"])
        );
        assert_eq!(
            units.wildcards["wild.net"],
            names(&["*.wild.net"]),
            "wild.net itself is not served"
        );
        assert_eq!(units.wildcards["forced.org"], names(&["*.forced.org"]));
        assert!(
            !units.wildcards.contains_key("lone.example.com"),
            "a lone name gets no wildcard"
        );
        assert_eq!(
            units.exacts,
            names(&[
                "c-acme.example.org",
                "example.org",
                "lone.example.com",
                "www.example.org"
            ])
        );
        // Adding a name moves no other name's base or unit.
        let more = Units::plan(
            &names(&[
                "example.org",
                "www.example.org",
                "c-acme.example.org",
                "lone.example.com",
                "*.wild.net",
                "new.example.org",
            ]),
            &names(&["forced.org"]),
        );
        assert_eq!(more.wildcards, units.wildcards);
    }

    #[test]
    fn wildcards_cover_exactly_one_label() {
        let w = names(&["example.com", "*.example.com"]);
        assert!(covers(&w, "example.com"));
        assert!(covers(&w, "www.example.com"));
        assert!(!covers(&w, "a.b.example.com"));
        assert!(!covers(&w, "badexample.com"));
        assert!(!covers(&w, ".example.com"));
    }

    fn cert(names: &[&str], issued_ago: u64, lifetime: u64) -> CertInfo {
        let now = SystemTime::now();
        CertInfo {
            serial: vec![1],
            authority_key_id: None,
            not_before: now - Duration::from_secs(issued_ago),
            not_after: now - Duration::from_secs(issued_ago) + Duration::from_secs(lifetime),
            dns_names: names.iter().map(|s| s.to_string()).collect(),
            ip_addrs: Vec::new(),
        }
    }

    #[test]
    fn exact_units_rest_while_the_wildcard_serves_them() {
        let w = names(&["example.com", "*.example.com"]);
        let now = SystemTime::now();
        let young = cert(&["example.com", "*.example.com"], 10, 600);
        let old = cert(&["example.com", "*.example.com"], 590, 600);
        // Ready: dormant at once, even before a wildcard certificate exists.
        assert!(dormant("www.example.com", true, Some((&w, None)), now));
        // Not ready (a readiness blip): a young wildcard still serves.
        assert!(dormant(
            "www.example.com",
            false,
            Some((&w, Some(&young))),
            now
        ));
        // Late in its life with the base not ready: the name needs its own.
        assert!(!dormant(
            "www.example.com",
            false,
            Some((&w, Some(&old))),
            now
        ));
        assert!(!dormant("www.example.com", false, Some((&w, None)), now));
        // Not covered, or no wildcard unit: never dormant.
        assert!(!dormant("a.b.example.com", true, Some((&w, None)), now));
        assert!(!dormant("lone.example.org", true, None, now));
    }

    #[test]
    fn bases_are_every_wildcard_base_and_every_lone_name() {
        let list = names(&[
            "example.com",
            "www.example.com",
            "*.shop.example.com",
            "lone.org",
        ]);
        assert_eq!(
            bases(&list, &names(&["forced.net"]))
                .into_iter()
                .collect::<Vec<_>>(),
            ["example.com", "forced.net", "lone.org", "shop.example.com"]
        );
    }

    #[test]
    fn renew_finds_the_covering_unit() {
        let list = names(&[
            "example.com",
            "www.example.com",
            "*.example.com",
            "lone.org",
        ]);
        let managed: BTreeSet<String> = list.iter().cloned().collect();
        let units = Units::plan(&list, &[]);
        assert_eq!(
            units.key_for("www.example.com", true, &managed).as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            units.key_for("www.example.com", false, &managed).as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            units.key_for("*.example.com", false, &managed).as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            units.key_for("lone.org", false, &managed).as_deref(),
            Some("lone.org")
        );
        assert_eq!(units.key_for("other.org", false, &managed), None);
    }
}
