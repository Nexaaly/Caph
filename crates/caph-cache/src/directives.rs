//! Conservative Cache-Control parsing and shared-cache storage policy.
//! Duplicate known directives or malformed values disable caching rather than guessing.

pub(crate) type Fields<'a> = &'a [(&'a [u8], &'a [u8])];

pub(crate) fn field<'a>(fields: Fields<'a>, name: &[u8]) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

pub(crate) fn has(fields: Fields<'_>, name: &[u8]) -> bool {
    field(fields, name).is_some()
}

#[derive(Default, Clone, Debug)]
pub(crate) struct Control {
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub public: bool,
    pub must_revalidate: bool,
    pub proxy_revalidate: bool,
    pub only_if_cached: bool,
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    pub max_stale: Option<Option<u64>>,
    pub min_fresh: Option<u64>,
    pub swr: Option<u64>,
    pub sie: Option<u64>,
}

impl Control {
    /// The origin said a shared cache may serve it to anyone.
    pub fn explicitly_shared(&self) -> bool {
        self.public || self.s_maxage.is_some()
    }

    /// Parses without allocating: requests carry `Cache-Control` often
    /// (`max-age=0` on reload), so this runs on cache hits.
    pub fn parse(fields: Fields<'_>) -> Option<Self> {
        let mut out = Self::default();
        let mut seen = 0u16; // one bit per `Directive`
        for (_, value) in fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"cache-control"))
        {
            // RFC 9111 section 5.2: directives are a comma-separated list. A quoted
            // string can contain commas, so split only outside quotes.
            let mut start = 0;
            let mut quoted = false;
            let mut escaped = false;
            for (i, &b) in value
                .iter()
                .enumerate()
                .chain(std::iter::once((value.len(), &b',')))
            {
                if b == b',' && !quoted {
                    let part = trim(&value[start..i]);
                    if part.is_empty() {
                        return None;
                    }
                    let (name, arg) = match part.iter().position(|&c| c == b'=') {
                        Some(pos) => (&part[..pos], Some(trim(&part[pos + 1..]))),
                        None => (part, None),
                    };
                    if !token(name) {
                        return None;
                    }
                    let directive = DIRECTIVES
                        .iter()
                        .find(|(known, _)| known.eq_ignore_ascii_case(name))
                        .map(|&(_, d)| d);
                    if let Some(d) = directive {
                        let bit = 1u16 << d as u16;
                        if seen & bit != 0 {
                            return None;
                        }
                        seen |= bit;
                    }
                    let number = || -> Option<u64> {
                        let raw = arg?;
                        let raw = if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"'
                        {
                            &raw[1..raw.len() - 1]
                        } else {
                            raw
                        };
                        if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
                            return None;
                        }
                        std::str::from_utf8(raw).ok()?.parse().ok()
                    };
                    match directive {
                        Some(Directive::NoStore) => {
                            if arg.is_some() {
                                return None;
                            }
                            out.no_store = true;
                        }
                        Some(Directive::NoCache) => {
                            out.no_cache = true;
                        } // RFC 9111 5.2.2.4: field-name form is treated as plain no-cache.
                        Some(Directive::Private) => {
                            out.private = true;
                        }
                        Some(Directive::Public) => {
                            if arg.is_some() {
                                return None;
                            }
                            out.public = true;
                        }
                        Some(Directive::MustRevalidate) => {
                            if arg.is_some() {
                                return None;
                            }
                            out.must_revalidate = true;
                        }
                        Some(Directive::ProxyRevalidate) => {
                            if arg.is_some() {
                                return None;
                            }
                            out.proxy_revalidate = true;
                        }
                        Some(Directive::OnlyIfCached) => {
                            if arg.is_some() {
                                return None;
                            }
                            out.only_if_cached = true;
                        }
                        Some(Directive::MaxAge) => out.max_age = Some(number()?),
                        Some(Directive::SMaxage) => out.s_maxage = Some(number()?),
                        Some(Directive::MaxStale) => {
                            out.max_stale = Some(if arg.is_some() { Some(number()?) } else { None })
                        }
                        Some(Directive::MinFresh) => out.min_fresh = Some(number()?),
                        Some(Directive::StaleWhileRevalidate) => out.swr = Some(number()?),
                        Some(Directive::StaleIfError) => out.sie = Some(number()?),
                        None => { /* Unknown extensions do not grant cacheability. */ }
                    }
                    start = i + 1;
                } else if b == b'"' && !escaped {
                    quoted = !quoted;
                }
                escaped = b == b'\\' && quoted && !escaped;
            }
            if quoted {
                return None;
            }
        }
        Some(out)
    }
}

/// The directives this cache acts on (RFC 9111 section 5.2, RFC 5861).
#[derive(Clone, Copy)]
enum Directive {
    NoStore,
    NoCache,
    Private,
    Public,
    MustRevalidate,
    ProxyRevalidate,
    OnlyIfCached,
    MaxAge,
    SMaxage,
    MaxStale,
    MinFresh,
    StaleWhileRevalidate,
    StaleIfError,
}

const DIRECTIVES: [(&[u8], Directive); 13] = [
    (b"no-store", Directive::NoStore),
    (b"no-cache", Directive::NoCache),
    (b"private", Directive::Private),
    (b"public", Directive::Public),
    (b"must-revalidate", Directive::MustRevalidate),
    (b"proxy-revalidate", Directive::ProxyRevalidate),
    (b"only-if-cached", Directive::OnlyIfCached),
    (b"max-age", Directive::MaxAge),
    (b"s-maxage", Directive::SMaxage),
    (b"max-stale", Directive::MaxStale),
    (b"min-fresh", Directive::MinFresh),
    (b"stale-while-revalidate", Directive::StaleWhileRevalidate),
    (b"stale-if-error", Directive::StaleIfError),
];

fn trim(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(u8::is_ascii_whitespace) {
        b = &b[1..];
    }
    while b.last().is_some_and(u8::is_ascii_whitespace) {
        b = &b[..b.len() - 1];
    }
    b
}

fn token(b: &[u8]) -> bool {
    !b.is_empty()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_and_malformed_directives_fail_closed() {
        assert!(Control::parse(&[(b"cache-control", b"max-age=60, max-age=1")]).is_none());
        // Directive names are case-insensitive (RFC 9111 section 5.2), so a
        // repeat in another case is still a repeat.
        assert!(Control::parse(&[(b"cache-control", b"max-age=60, Max-Age=1")]).is_none());
        assert_eq!(
            Control::parse(&[(b"cache-control", b"MAX-AGE=5, Public")])
                .map(|c| (c.max_age, c.public)),
            Some((Some(5), true))
        );
        assert!(Control::parse(&[(b"cache-control", b"max-age=oops")]).is_none());
        assert!(Control::parse(&[(b"cache-control", b"no-store=maybe")]).is_none());
    }
    #[test]
    fn quoted_numeric_and_field_name_no_cache() {
        let c = Control::parse(&[(b"cache-control", b"max-age=\"12\", no-cache=\"Set-Cookie\"")])
            .unwrap();
        assert_eq!(c.max_age, Some(12));
        assert!(c.no_cache);
    }
}
