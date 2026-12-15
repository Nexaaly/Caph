//! Sharded bounded storage, CLOCK eviction, streaming fill and cancellation-safe collapse.
//!
//! Eviction is CLOCK (second chance), O(1) amortized on every path: a hit only
//! sets the entry's reference bit (no reordering, as an LRU list would need);
//! a removal deletes from the map and leaves its ring record to be skipped
//! when the hand reaches it; the ring is compacted once stale records
//! outnumber live ones, so it stays bounded without eviction pressure.
//! A fixed budget slice belongs to each shard, so total accounted bytes never exceed
//! the configured budget without a global lock on hits. The slice can strand capacity.

use crate::{
    Encoding, Entry, Request, ResponseHead, Served, Stale, Status,
    directives::{Control, field, has},
    key::{Key, KeyLike, KeyRef},
};
use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::sync::watch;

struct Shard {
    index: usize,
    entries: HashMap<Key, Vec<Arc<Entry>>>,
    /// The CLOCK ring, oldest first; may hold records of removed entries.
    ring: VecDeque<(Key, u64)>,
    /// Entries stored (the ring's live records).
    live: usize,
    inflight: HashMap<Key, (u64, watch::Sender<Option<bool>>)>,
    used: usize,
    /// Bytes within `used` currently occupied by compressed body derivatives.
    encoded_bytes: usize,
    budget: usize,
    next_id: u64,
    /// Lookups answered from storage, and ones that had to ask the origin
    /// (a fill or a revalidation); counted under the lock already held.
    hits: u64,
    misses: u64,
}

/// What `caph status` shows for a cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub entries: usize,
    pub bytes: usize,
    pub hits: u64,
    pub misses: u64,
}

impl Shard {
    fn find(&self, key: &dyn KeyLike, id: u64) -> Option<&Arc<Entry>> {
        self.entries.get(key)?.iter().find(|e| e.id == id)
    }

    fn remove_id(&mut self, key: &dyn KeyLike, id: u64) {
        if let Some(variants) = self.entries.get_mut(key) {
            if let Some(pos) = variants.iter().position(|e| e.id == id) {
                let removed = variants.remove(pos);
                self.used = self.used.saturating_sub(removed.total_bytes());
                self.encoded_bytes = self.encoded_bytes.saturating_sub(removed.encoded_bytes());
                self.live = self.live.saturating_sub(1);
            }
            if variants.is_empty() {
                self.entries.remove(key);
            }
        }
        // The ring record stays; the hand skips it (see the module doc).
        if self.ring.len() > 2 * self.live + 64 {
            let entries = &self.entries;
            self.ring.retain(|(k, i)| {
                entries
                    .get(k as &dyn KeyLike)
                    .is_some_and(|v| v.iter().any(|e| e.id == *i))
            });
        }
    }

    /// Removes every variant stored under `key`.
    pub(super) fn remove_key(&mut self, key: &dyn KeyLike) {
        let ids: Vec<u64> = self
            .entries
            .get(key)
            .map(|v| v.iter().map(|e| e.id).collect())
            .unwrap_or_default();
        for id in ids {
            self.remove_id(key, id);
        }
    }

    /// Evicts one entry by CLOCK; false when nothing is left to evict.
    fn evict_one(&mut self) -> bool {
        // Each record is looked at most twice: once to clear its bit, once
        // to evict it, so this ends even when everything was referenced.
        let mut spare = self.ring.len();
        while let Some((key, id)) = self.ring.pop_front() {
            let Some(entry) = self.find(&key, id) else {
                continue; // removed earlier
            };
            if spare > 0 && entry.referenced.take() {
                spare -= 1;
                self.ring.push_back((key, id));
                continue;
            }
            self.remove_id(&key, id);
            return true;
        }
        false
    }
    fn insert(&mut self, key: Key, mut entry: Entry) -> bool {
        let bytes = entry.bytes;
        if bytes > self.budget {
            return false;
        }
        if let Some(old) = self
            .entries
            .get(&key as &dyn KeyLike)
            .and_then(|variants| {
                variants
                    .iter()
                    .find(|e| e.vary == entry.vary && e.head_only == entry.head_only)
            })
            .cloned()
        {
            self.remove_id(&key, old.id);
        }
        while self.used.saturating_add(bytes) > self.budget {
            if !self.evict_one() {
                return false;
            }
        }
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        entry.id = self.next_id;
        entry.shard = self.index;
        entry.key = Some(key.clone());
        self.used += bytes;
        self.live += 1;
        self.ring.push_back((key.clone(), entry.id));
        self.entries.entry(key).or_default().push(Arc::new(entry));
        true
    }
}

pub struct Cache {
    shards: Vec<Mutex<Shard>>,
    max_entry: usize,
    /// Picks a key's shard; randomly keyed, so no client can aim every
    /// key it sends at one shard's lock and budget slice.
    spread: RandomState,
}

pub enum Lookup<'a> {
    Bypass,
    OnlyIfCached,
    Hit(Served),
    /// A stale entry, and the fill slot for replacing it when no other
    /// request holds it.
    Stale(Stale, Option<Fill<'a>>),
    Fill(Fill<'a>),
    Wait(Wait),
}

impl Cache {
    pub fn new(total_bytes: usize, per_entry_bytes: usize, shards: usize) -> Self {
        let count = shards.max(1).min(total_bytes.max(1));
        let per = total_bytes / count;
        Self {
            shards: (0..count)
                .map(|index| {
                    Mutex::new(Shard {
                        index,
                        entries: HashMap::new(),
                        ring: VecDeque::new(),
                        live: 0,
                        inflight: HashMap::new(),
                        used: 0,
                        encoded_bytes: 0,
                        budget: per,
                        next_id: 0,
                        hits: 0,
                        misses: 0,
                    })
                })
                .collect(),
            max_entry: per_entry_bytes.min(total_bytes),
            spread: RandomState::new(),
        }
    }
    /// Panics while holding every shard's lock, poisoning them (tests only).
    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        for shard in &self.shards {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _held = shard.lock();
                panic!("poisoning the shard on purpose");
            }));
            assert!(shard.is_poisoned());
        }
    }

    /// CLOCK ring records across shards, live and stale (tests only).
    #[cfg(test)]
    pub(crate) fn ring_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).ring.len())
            .sum()
    }

    fn shard(&self, key: &dyn KeyLike) -> usize {
        (self.spread.hash_one(key) % self.shards.len() as u64) as usize
    }
    pub fn stats(&self) -> Stats {
        self.shards.iter().fold(Stats::default(), |sum, shard| {
            let shard = shard.lock().unwrap_or_else(|p| p.into_inner());
            Stats {
                entries: sum.entries + shard.live,
                bytes: sum.bytes + shard.used,
                hits: sum.hits + shard.hits,
                misses: sum.misses + shard.misses,
            }
        })
    }

    pub fn accounted_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).used)
            .sum()
    }

    /// Bytes currently charged to lazily cached compressed body derivatives
    /// (a subset of [`Self::accounted_bytes`]).
    pub fn encoded_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).encoded_bytes)
            .sum()
    }

    /// Lazily stores a compressed body derivative for `entry` under `encoding`,
    /// charging its payload bytes against the owning shard's byte budget.
    ///
    /// Refuses to store without evicting live entries when doing so would
    /// exceed `max_entry` (`entry.bytes + total_derivatives <= max_entry`) or
    /// the shard's budget, or if `entry` is ineligible, already has this coding,
    /// or was evicted/invalidated/replaced. A refused in-flight promotion claim
    /// is settled as rejected so later hits stay on streaming compression.
    pub fn store_encoded(&self, entry: &Arc<Entry>, encoding: Encoding, bytes: Arc<[u8]>) -> bool {
        if !entry.encoded_eligible() || bytes.is_empty() {
            entry.mark_encoded_rejected(encoding);
            return false;
        }
        let add = bytes.len();
        if entry.encoded(encoding).is_some() {
            entry.mark_encoded_stored(encoding);
            return false;
        }
        if entry
            .bytes
            .checked_add(add)
            .is_none_or(|total| total > self.max_entry)
        {
            entry.mark_encoded_rejected(encoding);
            return false;
        }
        let Some(key) = entry.key.as_ref() else {
            entry.mark_encoded_rejected(encoding);
            return false;
        };
        let Some(shard_lock) = self.shards.get(entry.shard) else {
            entry.mark_encoded_rejected(encoding);
            return false;
        };
        let mut shard = shard_lock.lock().unwrap_or_else(|p| p.into_inner());
        let still_live = shard
            .entries
            .get(key as &dyn KeyLike)
            .is_some_and(|variants| {
                variants
                    .iter()
                    .any(|e| e.id == entry.id && Arc::ptr_eq(e, entry))
            });
        if !still_live {
            entry.mark_encoded_rejected(encoding);
            return false;
        }
        if entry.encoded.bodies[encoding.index()].get().is_some() {
            entry.mark_encoded_stored(encoding);
            return false;
        }
        let cur_encoded = entry.encoded.bytes.load(Ordering::Relaxed);
        let Some(next_encoded) = cur_encoded.checked_add(add) else {
            entry.mark_encoded_rejected(encoding);
            return false;
        };
        if entry
            .bytes
            .checked_add(next_encoded)
            .is_none_or(|total| total > self.max_entry)
        {
            entry.mark_encoded_rejected(encoding);
            return false;
        }
        let Some(next_used) = shard.used.checked_add(add) else {
            entry.mark_encoded_rejected(encoding);
            return false;
        };
        if next_used > shard.budget {
            entry.mark_encoded_rejected(encoding);
            return false;
        }
        if entry.encoded.bodies[encoding.index()].set(bytes).is_ok() {
            entry.encoded.bytes.store(next_encoded, Ordering::Release);
            entry.mark_encoded_stored(encoding);
            shard.used = next_used;
            shard.encoded_bytes = shard.encoded_bytes.saturating_add(add);
            return true;
        }
        entry.mark_encoded_stored(encoding);
        false
    }
    pub fn lookup(&self, req: &Request<'_>) -> Lookup<'_> {
        let Some(control) = Control::parse(req.headers) else {
            return Lookup::Bypass;
        };
        // RFC 9111 sections 3 and 4: this version does not support partial
        // responses. Bypassing a no-store request is our stricter local policy.
        let Some(key) = KeyRef::new(req) else {
            return if control.only_if_cached {
                Lookup::OnlyIfCached
            } else {
                Lookup::Bypass
            };
        };
        if has(req.headers, b"range") || has(req.headers, b"if-range") {
            return if control.only_if_cached {
                Lookup::OnlyIfCached
            } else {
                Lookup::Bypass
            };
        }
        if control.no_store {
            return if control.only_if_cached {
                Lookup::OnlyIfCached
            } else {
                Lookup::Bypass
            };
        }
        let idx = self.shard(&key);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|p| p.into_inner());
        let chosen = shard
            .entries
            .get(&key as &dyn KeyLike)
            .and_then(|variants| {
                // RFC 9111 sections 4 and 4.1: when several variants match,
                // select the most recent response by Date, not insertion order.
                variants
                    .iter()
                    .filter(|e| {
                        e.matches(req.headers)
                            && (!e.head_only || req.method == b"HEAD")
                            && e.serves_credentialed(req.headers)
                    })
                    .max_by_key(|e| (e.date, e.id))
                    .cloned()
            });
        if let Some(entry) = chosen {
            let age = entry.age(req.now);
            let lifetime = entry.lifetime;
            let fresh = age < lifetime
                && !entry.control.no_cache
                && !control.no_cache
                && control.max_age.is_none_or(|m| age <= m)
                && control
                    .min_fresh
                    .is_none_or(|m| lifetime.saturating_sub(age) >= m);
            entry.referenced.mark();
            if fresh {
                shard.hits += 1;
                let not_modified = entry.client_not_modified(req);
                return Lookup::Hit(Served {
                    entry,
                    status: Status::Hit,
                    now: req.now,
                    not_modified,
                });
            }
            let stale_by = age.saturating_sub(lifetime);
            let allowed = entry.allows_stale()
                && !control.no_cache
                && control.max_age.is_none_or(|m| age <= m)
                && control
                    .min_fresh
                    .is_none_or(|m| lifetime.saturating_sub(age) >= m);
            let swr = allowed && entry.control.swr.is_some_and(|window| stale_by <= window);
            let max_stale = allowed
                && control
                    .max_stale
                    .is_some_and(|window| window.is_none_or(|s| stale_by <= s));
            if max_stale {
                shard.hits += 1;
                let not_modified = entry.client_not_modified(req);
                return Lookup::Hit(Served {
                    entry,
                    status: Status::Hit,
                    now: req.now,
                    not_modified,
                });
            }
            if control.only_if_cached && !swr {
                return Lookup::OnlyIfCached;
            }
            let stale = Stale {
                conditional: entry.conditional(),
                may_serve_on_error: entry.stale_if_error(req.now, req),
                serve_while_revalidating: swr,
                entry,
            };
            // The revalidation may come back as a new full response (the
            // resource changed): it must be able to replace the stale one,
            // or the entry would stay stale forever. The first request
            // claims the fill; concurrent ones forward without storing.
            shard.misses += 1;
            let fill = (!shard.inflight.contains_key(&key as &dyn KeyLike))
                .then(|| self.claim(&mut shard, idx, key.owned()));
            return Lookup::Stale(stale, fill);
        }
        if control.only_if_cached {
            return Lookup::OnlyIfCached;
        }
        if let Some((_, sender)) = shard.inflight.get(&key as &dyn KeyLike) {
            return Lookup::Wait(Wait::new(sender.subscribe()));
        }
        shard.misses += 1;
        Lookup::Fill(self.claim(&mut shard, idx, key.owned()))
    }

    /// Registers the one fill in flight for `key`; others wait on it.
    fn claim(&self, shard: &mut Shard, idx: usize, key: Key) -> Fill<'_> {
        let (sender, _) = watch::channel(None);
        shard.next_id = shard.next_id.wrapping_add(1);
        let fill_id = shard.next_id;
        shard.inflight.insert(key.clone(), (fill_id, sender));
        Fill::new(self, key, idx, fill_id)
    }

    /// After a successful wait, rerun selection with the current request clock.
    /// A timed-out or failed wait returns `false`; the caller forwards independently.
    pub async fn wait(&self, waiter: &mut Wait, timeout: Duration) -> bool {
        waiter.wait(timeout).await
    }

    /// On success, a collapsed waiter reselects the variant and reports a
    /// `fwd=uri-miss; collapsed` Cache-Status member (RFC 9211 section 2.6).
    /// `None` means timeout or failed fill: forward independently.
    pub async fn resume<'a>(
        &'a self,
        mut waiter: Wait,
        req: &Request<'_>,
        timeout: Duration,
    ) -> Option<Lookup<'a>> {
        let started = Instant::now();
        if !waiter.wait(timeout).await {
            return None;
        }
        // Re-evaluate freshness against the post-wait clock (RFC 9111 section
        // 4.2.3) by advancing the caller's clock by the monotonic wait time.
        let now = req.now.checked_add(started.elapsed()).unwrap_or(req.now);
        let refreshed = Request { now, ..*req };
        let mut lookup = self.lookup(&refreshed);
        if let Lookup::Hit(served) = &mut lookup {
            served.status = Status::Collapsed;
        }
        Some(lookup)
    }

    pub fn refresh_304(
        &self,
        req: &Request<'_>,
        old: &Arc<Entry>,
        head: &ResponseHead<'_>,
    ) -> Option<Served> {
        if head.status != 304 {
            return None;
        }
        let key = KeyRef::new(req)?.owned();
        let idx = self.shard(&key);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|p| p.into_inner());
        let exists = shard.entries.get(&key)?.iter().any(|e| Arc::ptr_eq(e, old));
        if !exists || !old.matches(req.headers) {
            return None;
        }
        // RFC 9111 sections 3.2 and 5.2.2.5/5.2.2.7: a validation
        // response can withdraw permission to retain the old representation.
        let control = Control::parse(head.headers);
        if control.as_ref().is_none_or(|c| c.no_store || c.private)
            || has(head.headers, b"set-cookie")
        {
            shard.remove_id(&key, old.id);
            return None;
        }
        if !has(head.headers, b"etag") && !has(head.headers, b"last-modified") {
            let selectable = shard
                .entries
                .get(&key)?
                .iter()
                .filter(|e| e.matches(req.headers))
                .count();
            if selectable != 1 {
                return None;
            }
        }
        // RFC 9111 sections 4.3.4 and 3.2: merge 304 metadata only into
        // the selected variant, then recompute age and freshness.
        let mut updated = old.refreshed(head)?;
        updated.bytes = entry_bytes(&key, &updated);
        shard.remove_id(&key, old.id);
        if !shard.insert(key.clone(), updated) {
            return None;
        }
        let entry = shard.entries.get(&key)?.last()?.clone();
        let not_modified = entry.client_not_modified(req);
        Some(Served {
            entry,
            status: Status::ForwardStale,
            now: head.response_time,
            not_modified,
        })
    }

    /// RFC 9111 section 4.3.5: a HEAD 200 updates matching GET metadata;
    /// a mismatch invalidates the GET representation.
    pub fn observe_head(&self, req: &Request<'_>, head: &ResponseHead<'_>) {
        if req.method != b"HEAD" || head.status != 200 {
            return;
        }
        let Some(key) = KeyRef::new(req).map(|k| k.owned()) else {
            return;
        };
        let idx = self.shard(&key);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|p| p.into_inner());
        let entries = shard.entries.get(&key).cloned().unwrap_or_default();
        for old in entries
            .into_iter()
            .filter(|e| !e.head_only && e.matches(req.headers))
        {
            let validators = [b"etag".as_slice(), b"last-modified"];
            let matches = validators.iter().any(|n| {
                field(head.headers, n).is_some_and(|v| {
                    old.headers
                        .iter()
                        .any(|(on, ov)| on.eq_ignore_ascii_case(n) && ov == v)
                })
            });
            let length_ok = field(head.headers, b"content-length").is_none_or(|v| {
                old.headers
                    .iter()
                    .any(|(n, ov)| n.eq_ignore_ascii_case(b"content-length") && ov == v)
            });
            let control_ok = Control::parse(head.headers)
                .is_some_and(|c| !c.no_store && !c.private)
                && !has(head.headers, b"set-cookie");
            if matches && length_ok && control_ok {
                if let Some(mut newer) = old.refreshed(head) {
                    newer.bytes = entry_bytes(&key, &newer);
                    shard.remove_id(&key, old.id);
                    shard.insert(key.clone(), newer);
                } else {
                    shard.remove_id(&key, old.id);
                }
            } else {
                shard.remove_id(&key, old.id);
            }
        }
    }
}

mod fill;
mod invalidation;

pub use fill::{Fill, Wait, Writer};

/// What an entry costs the budget: its key, fields, Vary key and body,
/// plus a fixed estimate of the bookkeeping around them.
fn entry_bytes(key: &Key, entry: &Entry) -> usize {
    key.len()
        + entry.headers.byte_len()
        + entry
            .vary
            .iter()
            .map(|(n, v)| n.len() + v.as_ref().map_or(0, Vec::len))
            .sum::<usize>()
        + entry.body.iter().map(|c| c.len()).sum::<usize>()
        + 128
}
