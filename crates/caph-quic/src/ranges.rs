//! A set of disjoint half-open `u64` ranges, kept sorted and merged: the
//! packet numbers we received (for ACK frames) and the stream offsets we
//! hold (for reassembly and retransmission).

use std::ops::Range;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeSet {
    /// Sorted by start, never touching or overlapping.
    ranges: Vec<Range<u64>>,
}

impl RangeSet {
    pub fn new() -> RangeSet {
        RangeSet::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Adds `range`, merging with neighbours. Returns whether any value in
    /// it was new.
    pub fn insert(&mut self, range: Range<u64>) -> bool {
        if range.is_empty() {
            return false;
        }
        // First range that ends at or after our start (could merge).
        let i = self.ranges.partition_point(|r| r.end < range.start);
        let mut j = i;
        let (mut start, mut end) = (range.start, range.end);
        let mut new = true;
        while j < self.ranges.len() && self.ranges[j].start <= end {
            if self.ranges[j].start <= range.start && self.ranges[j].end >= range.end {
                new = false;
            }
            start = start.min(self.ranges[j].start);
            end = end.max(self.ranges[j].end);
            j += 1;
        }
        self.ranges.splice(i..j, [start..end]);
        new
    }

    pub fn contains(&self, value: u64) -> bool {
        let i = self.ranges.partition_point(|r| r.end <= value);
        self.ranges.get(i).is_some_and(|r| r.start <= value)
    }

    /// Removes every value below `floor`.
    pub fn remove_below(&mut self, floor: u64) {
        let i = self.ranges.partition_point(|r| r.end <= floor);
        self.ranges.drain(..i);
        if let Some(first) = self.ranges.first_mut() {
            first.start = first.start.max(floor);
        }
    }

    /// Removes `range` (splitting a range it falls inside).
    pub fn remove(&mut self, range: Range<u64>) {
        let mut out = Vec::with_capacity(self.ranges.len() + 1);
        for r in self.ranges.drain(..) {
            if r.end <= range.start || r.start >= range.end {
                out.push(r);
                continue;
            }
            if r.start < range.start {
                out.push(r.start..range.start);
            }
            if r.end > range.end {
                out.push(range.end..r.end);
            }
        }
        self.ranges = out;
    }

    pub fn min(&self) -> Option<u64> {
        self.ranges.first().map(|r| r.start)
    }

    /// The largest value in the set.
    pub fn max(&self) -> Option<u64> {
        self.ranges.last().map(|r| r.end - 1)
    }

    /// The first range, lowest values.
    pub fn first(&self) -> Option<Range<u64>> {
        self.ranges.first().cloned()
    }

    /// Ranges from highest to lowest (the order ACK frames list them).
    pub fn iter_rev(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.ranges.iter().rev().cloned()
    }

    pub fn iter(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.ranges.iter().cloned()
    }

    /// Keeps only the `n` highest ranges (ACK frames stay bounded).
    pub fn keep_highest(&mut self, n: usize) {
        if self.ranges.len() > n {
            let drop = self.ranges.len() - n;
            self.ranges.drain(..drop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_merge_and_report_novelty() {
        let mut set = RangeSet::new();
        assert!(set.insert(10..20));
        assert!(set.insert(30..40));
        assert!(!set.insert(12..15), "already present");
        assert!(set.insert(20..30), "fills the gap");
        assert_eq!(set.iter().collect::<Vec<_>>(), [10..40]);
        assert!(set.insert(5..11));
        assert!(set.insert(50..60));
        assert_eq!(set.iter().collect::<Vec<_>>(), [5..40, 50..60]);
        assert!(set.contains(39) && !set.contains(40) && set.contains(55));
        assert_eq!((set.min(), set.max()), (Some(5), Some(59)));
        assert_eq!(set.iter_rev().collect::<Vec<_>>(), [50..60, 5..40]);
    }

    #[test]
    fn removal_splits_and_trims() {
        let mut set = RangeSet::new();
        set.insert(0..100);
        set.remove(40..60);
        assert_eq!(set.iter().collect::<Vec<_>>(), [0..40, 60..100]);
        set.remove_below(20);
        assert_eq!(set.iter().collect::<Vec<_>>(), [20..40, 60..100]);
        set.remove_below(50);
        assert_eq!(set.iter().collect::<Vec<_>>(), [60..100]);
        set.insert(0..10);
        set.keep_highest(1);
        assert_eq!(set.iter().collect::<Vec<_>>(), [60..100]);
    }
}
