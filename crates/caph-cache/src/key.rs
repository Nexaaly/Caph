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
    fn authority(&self) -> &[u8];
    fn target(&self) -> &[u8];
}

/// A request's key, borrowed.
#[derive(Clone, Copy)]
pub(crate) struct KeyRef<'a> {
    https: bool,
    authority: &'a [u8],
    target: &'a [u8],
}

impl<'a> KeyRef<'a> {
    /// `None` for a request this cache never answers: another method or
    /// scheme, no authority, a target not in origin form.
    pub(crate) fn new(req: &Request<'a>) -> Option<Self> {
        let https = match req.scheme {
            b"http" => false,
            b"https" => true,
            _ => return None,
        };
        if !matches!(req.method, b"GET" | b"HEAD")
            || req.authority.is_empty()
            || u32::try_from(req.authority.len()).is_err()
            || !req.target.starts_with(b"/")
        {
            return None;
        }
        Some(KeyRef {
            https,
            authority: req.authority,
            target: req.target,
        })
    }

    /// The stored form: one allocation, authority folded.
    pub(crate) fn owned(&self) -> Key {
        let bytes = self
            .authority
            .iter()
            .map(u8::to_ascii_lowercase)
            .chain(self.target.iter().copied())
            .collect();
        Key {
            https: self.https,
            authority_len: self.authority.len() as u32, // checked in `new`
            bytes,
        }
    }
}

/// A stored key: the folded authority followed by the target.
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
    fn authority(&self) -> &[u8] {
        self.authority
    }
    fn target(&self) -> &[u8] {
        self.target
    }
}

impl KeyLike for Key {
    fn https(&self) -> bool {
        self.https
    }
    fn authority(&self) -> &[u8] {
        &self.bytes[..self.authority_len as usize]
    }
    fn target(&self) -> &[u8] {
        &self.bytes[self.authority_len as usize..]
    }
}

impl<'a> Hash for dyn KeyLike + 'a {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u8(u8::from(self.https()));
        // The length first keeps authority and target apart.
        let authority = self.authority();
        state.write_usize(authority.len());
        let mut folded = [0u8; 64];
        for chunk in authority.chunks(folded.len()) {
            let out = &mut folded[..chunk.len()];
            out.copy_from_slice(chunk);
            out.make_ascii_lowercase();
            state.write(out);
        }
        state.write(self.target());
    }
}

impl<'a> PartialEq for dyn KeyLike + 'a {
    fn eq(&self, other: &Self) -> bool {
        self.https() == other.https()
            && self.authority().eq_ignore_ascii_case(other.authority())
            && self.target() == other.target()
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
}
