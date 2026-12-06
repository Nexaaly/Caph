//! Whether CAA records let the CA issue for a name (RFC 8659), including
//! RFC 8657's `accounturi` and `validationmethods` parameters, so `caph
//! check` can say so before an order fails at the CA. Pure: the caller finds
//! the relevant RRset (RFC 8659 section 3, climbing from the name, or from
//! `x` for `*.x`) and the CA's identities (its directory's `caaIdentities`).

/// One CAA record: flags, tag and value (RFC 8659 section 4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caa {
    pub flags: u8,
    pub tag: Vec<u8>,
    pub value: Vec<u8>,
}

/// RFC 8659 section 4.1: the Issuer Critical Flag.
const CRITICAL: u8 = 0x80;

/// `Ok` when `records` (the relevant RRset) let a CA known by `identities`
/// issue for a name, a wildcard when `wildcard`, to `account` (its URL, if
/// one exists yet) validating over `method` (such as `dns-01`); otherwise why
/// not, quoting the records that decide it.
pub fn permits(
    records: &[Caa],
    identities: &[String],
    wildcard: bool,
    account: Option<&str>,
    method: &str,
) -> Result<(), String> {
    let tag = |r: &Caa, name: &str| r.tag.eq_ignore_ascii_case(name.as_bytes());
    // RFC 8659 section 4.1: a critical property the CA does not know forbids
    // issuance. Let's Encrypt knows issue, issuewild and iodef.
    if let Some(unknown) = records.iter().find(|r| {
        r.flags & CRITICAL != 0 && !["issue", "issuewild", "iodef"].iter().any(|t| tag(r, t))
    }) {
        return Err(format!(
            "the critical CAA property `{}` is unknown to the CA, which forbids issuance",
            String::from_utf8_lossy(&unknown.tag)
        ));
    }
    // RFC 8659 section 4.3: for a wildcard, issuewild properties (when any
    // exist) replace issue properties; for other names they are ignored.
    let wild = wildcard && records.iter().any(|r| tag(r, "issuewild"));
    let property = if wild { "issuewild" } else { "issue" };
    let governing: Vec<&Caa> = records.iter().filter(|r| tag(r, property)).collect();
    if governing.is_empty() {
        return Ok(());
    }
    // Authorizations are additive (section 4.2): one matching record allows.
    if governing
        .iter()
        .any(|r| authorizes(&r.value, identities, account, method))
    {
        return Ok(());
    }
    let values: Vec<String> = governing
        .iter()
        .map(|r| format!("{property} \"{}\"", String::from_utf8_lossy(&r.value)))
        .collect();
    Err(format!(
        "CAA allows only {} (the CA is {})",
        values.join(", "),
        identities.join(", ")
    ))
}

/// Whether one issue value names the CA and its parameters admit this
/// account and method. A value outside the grammar authorizes nobody
/// (RFC 8659 section 4.2).
fn authorizes(value: &[u8], identities: &[String], account: Option<&str>, method: &str) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let (issuer, parameters) = value.split_once(';').unwrap_or((value, ""));
    let issuer = issuer.trim_matches(WSP);
    if !valid_domain(issuer) || !identities.iter().any(|i| i.eq_ignore_ascii_case(issuer)) {
        return false;
    }
    for parameter in parameters.split(';') {
        let parameter = parameter.trim_matches(WSP);
        if parameter.is_empty() {
            continue;
        }
        let Some((tag, value)) = parameter.split_once('=') else {
            return false;
        };
        let value = value.trim_matches(WSP);
        match tag.trim_matches(WSP).to_ascii_lowercase().as_str() {
            // RFC 8657 section 3: only this account may issue.
            "accounturi" if account != Some(value) => return false,
            // RFC 8657 section 4: only these validation methods.
            "validationmethods" if !value.split(',').any(|m| m == method) => return false,
            _ => {}
        }
    }
    true
}

const WSP: &[char] = &[' ', '\t'];

/// `label *("." label)`, `label = (ALPHA / DIGIT) *( *("-") (ALPHA / DIGIT))`.
fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caa(flags: u8, tag: &str, value: &str) -> Caa {
        Caa {
            flags,
            tag: tag.into(),
            value: value.into(),
        }
    }

    fn check(records: &[Caa], wildcard: bool) -> Result<(), String> {
        permits(
            records,
            &["letsencrypt.org".into()],
            wildcard,
            Some("https://acme/acct/1"),
            "dns-01",
        )
    }

    #[test]
    fn no_records_or_only_iodef_restrict_nothing() {
        assert!(check(&[], true).is_ok());
        assert!(check(&[caa(0, "iodef", "mailto:a@b")], true).is_ok());
    }

    #[test]
    fn issue_governs_wildcards_unless_issuewild_exists() {
        // RFC 8659 section 4.3, wild2: issue alone covers *.wild2 too.
        let issue = [caa(0, "issue", "letsencrypt.org")];
        assert!(check(&issue, true).is_ok());
        let other = [caa(0, "issue", "ca1.example.net")];
        let why = check(&other, true).unwrap_err();
        assert!(why.contains("issue \"ca1.example.net\""), "{why}");
        // wild: issue for names, issuewild for wildcards.
        let split = [
            caa(0, "issue", "letsencrypt.org"),
            caa(0, "issuewild", "ca2.example.org"),
        ];
        assert!(check(&split, false).is_ok());
        assert!(check(&split, true).unwrap_err().contains("issuewild"));
        // wild3: only a wildcard may be issued.
        let wild3 = [caa(0, "issuewild", "letsencrypt.org"), caa(0, "issue", ";")];
        assert!(check(&wild3, true).is_ok());
        assert!(check(&wild3, false).is_err());
    }

    #[test]
    fn authorizations_add_up_and_malformed_values_authorize_nobody() {
        let records = [
            caa(0, "issue", ";"),
            caa(0, "issue", "%%%%%"),
            caa(0, "issue", " LetsEncrypt.org "),
        ];
        assert!(check(&records, false).is_ok());
        assert!(check(&records[..2], false).is_err());
    }

    #[test]
    fn account_and_method_parameters_bind_the_authorization() {
        let bound = [caa(
            0,
            "issue",
            "letsencrypt.org; accounturi=https://acme/acct/1",
        )];
        assert!(check(&bound, false).is_ok());
        let other = [caa(
            0,
            "issue",
            "letsencrypt.org; accounturi=https://acme/acct/2",
        )];
        assert!(check(&other, false).is_err());
        // Before an account exists, a new one cannot match.
        assert!(permits(&bound, &["letsencrypt.org".into()], false, None, "dns-01").is_err());
        let http_only = [caa(
            0,
            "issue",
            "letsencrypt.org; validationmethods=http-01",
        )];
        assert!(check(&http_only, false).is_err());
        let both = [caa(
            0,
            "issuewild",
            "letsencrypt.org; validationmethods=http-01,dns-01",
        )];
        assert!(check(&both, true).is_ok());
    }

    #[test]
    fn a_critical_unknown_property_forbids_issuance() {
        let records = [caa(128, "tbs", "x"), caa(0, "issue", "letsencrypt.org")];
        assert!(check(&records, false).unwrap_err().contains("`tbs`"));
        assert!(check(&[caa(0, "tbs", "x")], false).is_ok());
    }
}
