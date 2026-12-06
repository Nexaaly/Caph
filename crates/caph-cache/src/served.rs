//! Answering from a stored entry: the fields a hit sends (`Served`), a
//! stale entry's options (`Stale`), and this cache's `Cache-Status` member
//! (RFC 9211), all without allocating on a fresh hit.

use crate::{Conditional, Entry, Request};
use std::{io::Write, sync::Arc, time::SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Hit,
    ForwardMiss,
    ForwardStale,
    Collapsed,
    Stored,
}

impl Status {
    /// This cache's `Cache-Status` list member. RFC 9211 sections 2.1-2.6:
    /// `hit` and `fwd` are exclusive; `collapsed` and `stored` only
    /// accompany `fwd`.
    pub fn member(self, ttl: Option<i64>) -> Text {
        let text: &[u8] = match self {
            Self::Hit => b"Caph; hit",
            Self::ForwardMiss => b"Caph; fwd=uri-miss",
            Self::ForwardStale => b"Caph; fwd=stale",
            Self::Collapsed => b"Caph; fwd=uri-miss; collapsed",
            Self::Stored => b"Caph; fwd=uri-miss; stored",
        };
        let mut out = Text::default();
        out.push(text);
        if let Some(ttl) = ttl {
            out.push(b"; ttl=");
            out.number(ttl);
        }
        out
    }
}

/// `Age` and `Cache-Status` for one response, formatted on the stack.
pub struct Computed {
    age: Text,
    status: Text,
}

/// A short field value built on the stack: a `Cache-Status` member or an
/// `Age`. The longest, a collapsed member with `ttl=i64::MIN`, is 59 bytes.
pub struct Text {
    buf: [u8; 64],
    len: usize,
}

impl Default for Text {
    fn default() -> Self {
        Text {
            buf: [0; 64],
            len: 0,
        }
    }
}

impl Text {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    pub fn number(&mut self, n: impl std::fmt::Display) {
        let mut rest = &mut self.buf[self.len..];
        let room = rest.len();
        // Writing into a slice formats without allocating; 20 digits fit.
        let _ = write!(rest, "{n}");
        self.len += room - rest.len();
    }
}

#[derive(Clone)]
pub struct Served {
    pub entry: Arc<Entry>,
    pub status: Status,
    pub now: SystemTime,
    pub not_modified: bool,
}

impl Served {
    /// The fields this cache computes for the response: the current `Age`
    /// (RFC 9111 section 5.1) and its `Cache-Status` member (RFC 9211).
    pub fn computed(&self) -> Computed {
        let mut age = Text::default();
        age.number(self.entry.age(self.now));
        Computed {
            age,
            status: self.status.member(Some(self.entry.ttl(self.now))),
        }
    }

    /// The response's fields, without allocating: the stored ones except
    /// `Age` (and `Content-Length` on a 304), then `computed`. The
    /// `Cache-Status` member is a field line of its own after any stored
    /// one, which RFC 9110 section 5.3 makes the same as appending it to that
    /// list, so the list stays in origin-to-user order (RFC 9211 section 2).
    pub fn fields<'a>(
        &'a self,
        computed: &'a Computed,
    ) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone + 'a {
        let not_modified = self.not_modified;
        self.entry
            .headers
            .iter()
            .filter(move |(name, _)| {
                !(name.eq_ignore_ascii_case(b"age")
                    || (not_modified && name.eq_ignore_ascii_case(b"content-length")))
            })
            .chain([
                (b"Age".as_slice(), computed.age.as_bytes()),
                (b"Cache-Status".as_slice(), computed.status.as_bytes()),
            ])
    }

    /// `fields`, collected (tests only; a hit must not allocate).
    #[cfg(test)]
    pub(crate) fn headers(&self) -> Vec<crate::Header> {
        let computed = self.computed();
        self.fields(&computed)
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect()
    }

    pub fn status_code(&self) -> u16 {
        if self.not_modified {
            304
        } else {
            self.entry.status
        }
    }
}

#[derive(Clone)]
pub struct Stale {
    pub entry: Arc<Entry>,
    pub conditional: Conditional,
    pub serve_while_revalidating: bool,
    pub may_serve_on_error: bool,
}

impl Stale {
    /// The caller must start a background validation when using this result.
    /// RFC 5861 section 3 permits serving within the SWR window.
    pub fn while_revalidating(&self, req: &Request<'_>) -> Option<Served> {
        self.serve_while_revalidating.then(|| Served {
            entry: self.entry.clone(),
            status: Status::ForwardStale,
            now: req.now,
            not_modified: self.entry.client_not_modified(req),
        })
    }
    /// `None` denotes a connect failure; only 500/502/503/504 qualify as
    /// HTTP errors under RFC 5861 section 4.
    pub fn on_error(&self, req: &Request<'_>, status: Option<u16>) -> Option<Served> {
        (self.may_serve_on_error && status.is_none_or(|s| matches!(s, 500 | 502 | 503 | 504))).then(
            || Served {
                entry: self.entry.clone(),
                status: Status::ForwardStale,
                now: req.now,
                not_modified: self.entry.client_not_modified(req),
            },
        )
    }
}
