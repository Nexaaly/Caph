//! The primary cache key (RFC 9111 section 2): the request's scheme, authority
//! and target. Scheme and authority are case-insensitive (RFC 3986 section
//! 6.2.2.1), so they compare folded; the target compares byte for byte, since
//! the proxy has canonicalized it.
//!
//! A lookup never allocates: [`KeyRef`] borrows the request's components and
//! finds the stored [`Key`] through `Borrow<dyn KeyLike>`, whose `Hash` and
//! `Eq` treat both forms identically. A stored key is one shared allocation,
//! so the CLOCK ring's record and a fill in flight cost a reference count.

use crate::Request;
use std::{
    borrow::Borrow,
    hash::{Hash, Hasher},
    sync::Arc,
};

/// What `Key` and `KeyRef` have in common; hashed and compared as one type.
pub(crate) trait KeyLike {
    fn https(&self) -> bool;
    /// Logical `(part1, part2)` of the normalized authority (lowercase host
    /// without trailing dots, plus non-default `:port` when present). Splitting
    /// into two slices lets [`KeyRef`] strip a trailing dot before `:port` with
    /// zero allocations while hashing and comparing identically to [`Key`].
    fn authority_parts(&self) -> (&[u8], &[u8]);
    fn target(&self) -> &[u8];
}

/// Splits `authority` into `(host, port)` under RFC 3986 section 6.2.3
/// scheme-based normalization and `server.rs` host normalization: strips
/// trailing DNS root dots from non-IPv6 hosts, strips the scheme's default
/// port (`:80` for HTTP, `:443` for HTTPS), and rejects empty hosts or
/// malformed / leading-zero ports (`:0`, `:00443`) fail-closed.
fn normalize_authority(authority: &[u8], https: bool) -> Option<(&[u8], &[u8])> {
    if authority.is_empty() {
        return None;
    }
    let (mut host, port) = if authority[0] == b'[' {
        let close = authority.iter().position(|&b| b == b']')?;
        if close <= 1 {
            return None;
        }
        let rest = &authority[close + 1..];
        if !rest.is_empty() && !rest.starts_with(b":") {
            return None;
        }
        (&authority[..=close], rest)
    } else {
        match authority.iter().position(|&b| b == b':') {
            Some(colon) => (&authority[..colon], &authority[colon..]),
            None => (authority, &b""[..]),
        }
    };
    if host.first() != Some(&b'[') {
        while host.last() == Some(&b'.') {
            host = &host[..host.len() - 1];
        }
    }
    if host.is_empty() {
        return None;
    }
    let default = if https { &b":443"[..] } else { &b":80"[..] };
    let port = if port == default {
        &b""[..]
    } else if !port.is_empty() {
        let digits = &port[1..];
        if digits.is_empty()
            || digits.len() > 5
            || digits[0] == b'0'
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let parsed = digits
            .iter()
            .fold(0u32, |acc, &b| acc * 10 + u32::from(b - b'0'));
        if parsed == 0 || parsed > u32::from(u16::MAX) {
            return None;
        }
        port
    } else {
        port
    };
    Some((host, port))
}

/// A request's key, borrowed.
#[derive(Clone, Copy)]
pub(crate) struct KeyRef<'a> {
    https: bool,
    host: &'a [u8],
    port: &'a [u8],
    target: &'a [u8],
}

impl<'a> KeyRef<'a> {
    /// `None` for a request this cache never answers: another method or
    /// scheme, no/malformed authority, a target not in origin form.
    pub(crate) fn new(req: &Request<'a>) -> Option<Self> {
        let https = match req.scheme {
            b"http" => false,
            b"https" => true,
            _ => return None,
        };
        if !matches!(req.method, b"GET" | b"HEAD") || !req.target.starts_with(b"/") {
            return None;
        }
        let (host, port) = normalize_authority(req.authority, https)?;
        if u32::try_from(host.len() + port.len()).is_err() {
            return None;
        }
        Some(KeyRef {
            https,
            host,
            port,
            target: req.target,
        })
    }

    /// The stored form: one allocation, canonical authority folded.
    pub(crate) fn owned(&self) -> Key {
        let authority_len = (self.host.len() + self.port.len()) as u32; // checked in `new`
        let bytes = self
            .host
            .iter()
            .map(u8::to_ascii_lowercase)
            .chain(self.port.iter().copied())
            .chain(self.target.iter().copied())
            .collect();
        Key {
            https: self.https,
            authority_len,
            bytes,
        }
    }
}

/// A stored key: the folded canonical authority followed by the target.
#[derive(Clone)]
pub(crate) struct Key {
    https: bool,
    authority_len: u32,
    bytes: Arc<[u8]>,
}

impl Key {
    /// The bytes it holds, for the entry's budget.
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl KeyLike for KeyRef<'_> {
    fn https(&self) -> bool {
        self.https
    }
    fn authority_parts(&self) -> (&[u8], &[u8]) {
        (self.host, self.port)
    }
    fn target(&self) -> &[u8] {
        self.target
    }
}

impl KeyLike for Key {
    fn https(&self) -> bool {
        self.https
    }
    fn authority_parts(&self) -> (&[u8], &[u8]) {
        (&self.bytes[..self.authority_len as usize], &[])
    }
    fn target(&self) -> &[u8] {
        &self.bytes[self.authority_len as usize..]
    }
}

impl<'a> Hash for dyn KeyLike + 'a {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u8(u8::from(self.https()));
        // The length first keeps authority and target apart.
        let (p1, p2) = self.authority_parts();
        state.write_usize(p1.len() + p2.len());
        // Buffer both parts through one 64-byte stack window so `KeyRef` and
        // `Key` issue byte-for-byte identical `Hasher::write` chunks.
        let mut folded = [0u8; 64];
        let mut len = 0usize;
        for part in [p1, p2] {
            let mut rest = part;
            while !rest.is_empty() {
                let take = rest.len().min(folded.len() - len);
                let dst = &mut folded[len..len + take];
                dst.copy_from_slice(&rest[..take]);
                dst.make_ascii_lowercase();
                len += take;
                rest = &rest[take..];
                if len == folded.len() {
                    state.write(&folded);
                    len = 0;
                }
            }
        }
        if len > 0 {
            state.write(&folded[..len]);
        }
        state.write(self.target());
    }
}

impl<'a> PartialEq for dyn KeyLike + 'a {
    fn eq(&self, other: &Self) -> bool {
        if self.https() != other.https() || self.target() != other.target() {
            return false;
        }
        let (a1, a2) = self.authority_parts();
        let (b1, b2) = other.authority_parts();
        a1.len() + a2.len() == b1.len() + b2.len()
            && a1
                .iter()
                .chain(a2)
                .zip(b1.iter().chain(b2))
                .all(|(x, y)| x.eq_ignore_ascii_case(y))
    }
}

impl<'a> Eq for dyn KeyLike + 'a {}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self as &dyn KeyLike).hash(state);
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        (self as &dyn KeyLike) == (other as &dyn KeyLike)
    }
}

impl Eq for Key {}

impl<'a> Borrow<dyn KeyLike + 'a> for Key {
    fn borrow(&self) -> &(dyn KeyLike + 'a) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        hash::{BuildHasher, RandomState},
        time::SystemTime,
    };

    fn key<'a>(scheme: &'a [u8], authority: &'a [u8], target: &'a [u8]) -> Option<KeyRef<'a>> {
        KeyRef::new(&Request {
            method: b"GET",
            scheme,
            authority,
            target,
            headers: &[],
            now: SystemTime::UNIX_EPOCH,
        })
    }

    #[test]
    fn borrowed_and_stored_keys_hash_and_compare_alike() {
        let state = RandomState::new();
        // A long authority crosses the 64-byte folding chunks.
        let long = [b'A'; 150];
        for (authority, folded) in [
            (b"Example.TEST".as_slice(), b"example.test".as_slice()),
            (&long, &[b'a'; 150]),
        ] {
            let stored = key(b"https", folded, b"/a?b").unwrap().owned();
            let asked = key(b"https", authority, b"/a?b").unwrap();
            assert!(&asked as &dyn KeyLike == &stored as &dyn KeyLike);
            assert_eq!(
                state.hash_one(&asked as &dyn KeyLike),
                state.hash_one(&stored)
            );
            let map = HashMap::from([(stored, 1)]);
            assert_eq!(map.get(&asked as &dyn KeyLike), Some(&1));
        }
    }

    #[test]
    fn keys_differ_by_scheme_authority_target_and_their_boundary() {
        let a = key(b"https", b"example.test", b"/x/y").unwrap().owned();
        let map = HashMap::from([(a, ())]);
        for other in [
            key(b"http", b"example.test", b"/x/y"),
            key(b"https", b"example.test", b"/X/y"),
            key(b"https", b"example.test/x", b"/y"),
            key(b"https", b"other.test", b"/x/y"),
        ] {
            assert!(!map.contains_key(&other.unwrap() as &dyn KeyLike));
        }
        assert!(key(b"HTTPS", b"example.test", b"/x").is_none());
        assert!(key(b"https", b"", b"/x").is_none());
        assert!(key(b"https", b"example.test", b"*").is_none());
    }

    #[test]
    fn canonical_authority_collapses_case_trailing_dots_and_default_ports() {
        let state = RandomState::new();
        let https_stored = key(b"https", b"example.test", b"/page").unwrap().owned();
        let map = HashMap::from([(https_stored.clone(), 1)]);
        for variant in [
            b"EXAMPLE.TEST".as_slice(),
            b"example.test:443",
            b"EXAMPLE.TEST:443",
            b"example.test.",
            b"example.test.:443",
            b"example.test..",
        ] {
            let asked = key(b"https", variant, b"/page").unwrap();
            assert!(&asked as &dyn KeyLike == &https_stored as &dyn KeyLike);
            assert_eq!(
                state.hash_one(&asked as &dyn KeyLike),
                state.hash_one(&https_stored),
                "hash mismatch for {:?}",
                String::from_utf8_lossy(variant)
            );
            assert_eq!(map.get(&asked as &dyn KeyLike), Some(&1));
        }

        // HTTP strips :80 (not :443).
        let http_stored = key(b"http", b"example.test", b"/page").unwrap().owned();
        let http_80 = key(b"http", b"EXAMPLE.TEST.:80", b"/page").unwrap();
        let http_443 = key(b"http", b"example.test:443", b"/page").unwrap();
        assert!(&http_80 as &dyn KeyLike == &http_stored as &dyn KeyLike);
        assert_eq!(
            state.hash_one(&http_80 as &dyn KeyLike),
            state.hash_one(&http_stored)
        );
        assert!(&http_443 as &dyn KeyLike != &http_stored as &dyn KeyLike);

        // Non-default ports keep distinct keys while normalizing trailing dots
        // and case across the 64-byte chunk boundary.
        let mut long_with_dot = vec![b'A'; 70];
        long_with_dot.extend_from_slice(b".:8443");
        let mut long_canonical = vec![b'a'; 70];
        long_canonical.extend_from_slice(b":8443");
        let stored_port = key(b"https", &long_canonical, b"/x").unwrap().owned();
        let asked_port = key(b"https", &long_with_dot, b"/x").unwrap();
        assert!(&asked_port as &dyn KeyLike == &stored_port as &dyn KeyLike);
        assert_eq!(
            state.hash_one(&asked_port as &dyn KeyLike),
            state.hash_one(&stored_port)
        );

        // IPv6 default port normalization.
        let v6_stored = key(b"https", b"[2001:db8::1]", b"/").unwrap().owned();
        let v6_asked = key(b"https", b"[2001:DB8::1]:443", b"/").unwrap();
        assert!(&v6_asked as &dyn KeyLike == &v6_stored as &dyn KeyLike);
        assert_eq!(
            state.hash_one(&v6_asked as &dyn KeyLike),
            state.hash_one(&v6_stored)
        );

        // Malformed / leading-zero ports and dot-only hosts fail closed.
        for bad in [
            b".".as_slice(),
            b"..",
            b":80",
            b"example.test:",
            b"example.test:0",
            b"example.test:00443",
            b"example.test:65536",
            b"[]",
            b"[::1]junk",
        ] {
            assert!(
                key(b"https", bad, b"/").is_none(),
                "accepted malformed authority {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
