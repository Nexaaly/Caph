//! One fill in flight: the request that fetches a missing or changed
//! response streams it into a [`Writer`], and concurrent requests for the same
//! key [`Wait`] on it (request collapsing). Dropping a fill at any point
//! releases its waiters; only a complete body is ever stored.

use super::{Cache, Key, entry_bytes};
use crate::{
    Entry, Request, ResponseHead,
    directives::{field, has},
    key::{KeyLike, KeyRef},
};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

enum CacheRef<'a> {
    Borrowed(&'a Cache),
    Owned(Arc<Cache>),
}

impl std::ops::Deref for CacheRef<'_> {
    type Target = Cache;
    fn deref(&self) -> &Cache {
        match self {
            CacheRef::Borrowed(c) => c,
            CacheRef::Owned(c) => c,
        }
    }
}

pub struct Fill<'a> {
    cache: CacheRef<'a>,
    key: Key,
    shard: usize,
    fill_id: u64,
    done: bool,
    stored: bool,
}

impl<'a> Fill<'a> {
    pub(super) fn new(cache: &'a Cache, key: Key, shard: usize, fill_id: u64) -> Self {
        Fill {
            cache: CacheRef::Borrowed(cache),
            key,
            shard,
            fill_id,
            done: false,
            stored: false,
        }
    }

    /// Transfers this fill slot to an owned `Arc<Cache>` so a background task
    /// (such as stale-while-revalidate) keeps the inflight slot across `spawn`
    /// with no window for duplicate refreshes.
    pub fn into_owned(mut self, cache: Arc<Cache>) -> Fill<'static> {
        debug_assert!(std::ptr::eq(&*self.cache, &*cache));
        self.done = true;
        Fill {
            cache: CacheRef::Owned(cache),
            key: self.key.clone(),
            shard: self.shard,
            fill_id: self.fill_id,
            done: false,
            stored: self.stored,
        }
    }

    /// Ends the fill without a new body because the stale entry it was
    /// claimed for was refreshed in place (a 304): waiters look again and
    /// find it, instead of each asking the origin.
    pub fn refreshed(mut self) {
        self.stored = true;
    }

    pub fn begin(self, req: &Request<'_>, head: &ResponseHead<'_>) -> Option<Writer<'a>> {
        if &KeyRef::new(req)? as &dyn KeyLike != &self.key as &dyn KeyLike {
            return None;
        }
        let head_only = req.method == b"HEAD";
        let entry = Entry::from_head(req, head, head_only)?;
        let bytes = entry_bytes(&self.key, &entry);
        if bytes > self.cache.max_entry {
            return None;
        }
        let expected_length = field(head.headers, b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.parse::<usize>().ok());
        if has(head.headers, b"content-length") && expected_length.is_none() {
            return None;
        }
        Some(Writer {
            fill: self,
            entry,
            chunks: Vec::new(),
            bytes,
            aborted: false,
            expected_length,
            body_bytes: 0,
        })
    }
}

impl Fill<'_> {
    fn release(&mut self) {
        if self.done {
            return;
        }
        let mut shard = self.cache.shards[self.shard]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if shard
            .inflight
            .get(&self.key)
            .is_some_and(|(id, _)| *id == self.fill_id)
            && let Some((_, sender)) = shard.inflight.remove(&self.key)
        {
            sender.send_replace(Some(self.stored));
        }
        self.done = true;
    }
}

impl Drop for Fill<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct Writer<'a> {
    fill: Fill<'a>,
    entry: Entry,
    chunks: Vec<Arc<[u8]>>,
    bytes: usize,
    aborted: bool,
    expected_length: Option<usize>,
    body_bytes: usize,
}

impl Writer<'_> {
    fn abort(&mut self) {
        self.aborted = true;
        self.chunks.clear();
        self.chunks.shrink_to_fit();
        self.bytes = 0;
        self.fill.release();
    }

    #[cfg(test)]
    pub(crate) fn buffered_chunks(&self) -> usize {
        self.chunks.len()
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.bytes
    }

    /// Returns false when the entry limit is exceeded, immediately freeing
    /// buffered chunks and releasing collapsed waiters.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        if self.aborted {
            return false;
        }
        if self.entry.head_only && !chunk.is_empty() {
            self.abort();
            return false;
        }
        let Some(next) = self.bytes.checked_add(chunk.len()) else {
            self.abort();
            return false;
        };
        if next > self.fill.cache.max_entry {
            self.abort();
            return false;
        }
        self.chunks.push(Arc::from(chunk));
        self.bytes = next;
        self.body_bytes += chunk.len();
        true
    }
    /// Call only after the entire body has been received and no unretained trailers
    /// remain. Aborted or dropped writers never store incomplete responses.
    pub fn finish(mut self) -> bool {
        if self.aborted
            || (!self.entry.head_only && self.expected_length.is_some_and(|n| n != self.body_bytes))
        {
            return false;
        }
        let mut entry = self.entry;
        entry.body = std::mem::take(&mut self.chunks).into();
        entry.bytes = self.bytes;
        let stored = {
            let mut shard = self.fill.cache.shards[self.fill.shard]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if shard
                .inflight
                .get(&self.fill.key)
                .is_some_and(|(id, _)| *id == self.fill.fill_id)
            {
                shard.insert(self.fill.key.clone(), entry)
            } else {
                false
            }
        };
        self.fill.stored = stored;
        stored
    }
}

pub struct Wait {
    receiver: watch::Receiver<Option<bool>>,
}
impl Wait {
    pub(super) fn new(receiver: watch::Receiver<Option<bool>>) -> Self {
        Wait { receiver }
    }

    pub async fn wait(&mut self, duration: Duration) -> bool {
        if let Some(stored) = *self.receiver.borrow() {
            return stored;
        }
        if tokio::time::timeout(duration, self.receiver.changed())
            .await
            .is_err()
        {
            return false;
        }
        self.receiver.borrow().unwrap_or(false)
    }
}
