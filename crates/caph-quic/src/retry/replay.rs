//! Fixed-capacity O(1) anti-replay nonce filter for stateless QUIC Retry
//! tokens (RFC 9000 section 8.1.4).
//!
//! Backed by a fixed-size FIFO ring buffer and an open-addressed
//! linear-probing index table using Knuth Algorithm R backward-shift deletion.
//! Invariants kept here:
//! - Memory is allocated once at construction and never grows.
//! - Hash table load factor never exceeds 0.5 and no tombstones accumulate.
//! - Every occupied ring entry is reachable from its home slot in the table.

use std::hash::{BuildHasher, RandomState};

use super::TOKEN_NONCE_LEN;

pub(super) const EMPTY_SLOT: u32 = u32::MAX;

/// Fixed-capacity FIFO set of 96-bit nonces backed by a ring buffer and an
/// open-addressed linear-probing index table with backward-shift deletion.
pub(super) struct ReplayFilter {
    ring: Box<[Option<[u8; TOKEN_NONCE_LEN]>]>,
    /// Power-of-two open-addressed table mapping hashed nonces to ring indices.
    pub(super) table: Box<[u32]>,
    hasher: RandomState,
    cursor: usize,
    len: usize,
}

impl ReplayFilter {
    pub(super) fn new(capacity: usize) -> ReplayFilter {
        let cap = capacity.max(1);
        let slots = cap
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("replay filter capacity within usize");
        assert!(cap < EMPTY_SLOT as usize, "replay filter capacity fits u32");
        ReplayFilter {
            ring: vec![None; cap].into_boxed_slice(),
            table: vec![EMPTY_SLOT; slots].into_boxed_slice(),
            hasher: RandomState::new(),
            cursor: 0,
            len: 0,
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.ring.len()
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn slot_of(&self, nonce: &[u8; TOKEN_NONCE_LEN]) -> usize {
        (self.hasher.hash_one(nonce) as usize) & (self.table.len() - 1)
    }

    /// Returns `true` and records `nonce` if unseen; returns `false` if
    /// `nonce` is already present (replay).
    pub(super) fn check_and_insert(&mut self, nonce: [u8; TOKEN_NONCE_LEN]) -> bool {
        let mask = self.table.len() - 1;
        let mut pos = self.slot_of(&nonce);
        loop {
            let entry = self.table[pos];
            if entry == EMPTY_SLOT {
                break;
            }
            if self.ring[entry as usize] == Some(nonce) {
                return false;
            }
            pos = (pos + 1) & mask;
        }

        let ring_idx = self.cursor;
        if let Some(evicted) = self.ring[ring_idx].take() {
            self.table_remove(&evicted, ring_idx as u32);
            self.len -= 1;
        }
        // Re-probe after potential backward-shift removal.
        let mut insert_pos = self.slot_of(&nonce);
        while self.table[insert_pos] != EMPTY_SLOT {
            insert_pos = (insert_pos + 1) & mask;
        }
        self.ring[ring_idx] = Some(nonce);
        self.table[insert_pos] = ring_idx as u32;
        self.cursor = (ring_idx + 1) % self.ring.len();
        self.len += 1;
        true
    }

    /// Knuth Vol. 3 Section 6.4 Algorithm R (backward-shift deletion) to keep
    /// the linear-probing table tombstone-free forever.
    fn table_remove(&mut self, nonce: &[u8; TOKEN_NONCE_LEN], ring_idx: u32) {
        let mask = self.table.len() - 1;
        let mut pos = self.slot_of(nonce);
        loop {
            let entry = self.table[pos];
            debug_assert_ne!(entry, EMPTY_SLOT, "ring entry must exist in hash table");
            if entry == ring_idx {
                break;
            }
            pos = (pos + 1) & mask;
        }

        let mut hole = pos;
        let mut scan = (hole + 1) & mask;
        loop {
            let candidate = self.table[scan];
            if candidate == EMPTY_SLOT {
                self.table[hole] = EMPTY_SLOT;
                break;
            }
            let cand_nonce = self.ring[candidate as usize].expect("occupied ring entry");
            let home = self.slot_of(&cand_nonce);
            // Move `candidate` back into `hole` iff `hole` lies in the cyclic
            // interval [home, scan), preserving linear-probe reachability.
            let dist_hole = hole.wrapping_sub(home) & mask;
            let dist_scan = scan.wrapping_sub(home) & mask;
            if dist_hole < dist_scan {
                self.table[hole] = candidate;
                hole = scan;
            }
            scan = (scan + 1) & mask;
        }
    }
}
