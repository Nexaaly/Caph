//! Dense parked slots and an indexed deadline heap. Lookup uses the epoll slot
//! token, not a hash table. Remove is O(log n), and expiry inspects only the heap
//! root: quiet ticks do not scan sockets. Deadlines may reorder after reload.
use super::Idle;

#[derive(Default)]
pub(super) struct Store {
    pub(super) slots: Vec<Option<Idle>>,
    heap: Vec<u32>,
    free: Vec<u32>,
}

impl Store {
    pub(super) fn insert(&mut self, mut entry: Idle) -> u32 {
        let index = self.free.pop().unwrap_or_else(|| {
            let index = u32::try_from(self.slots.len()).expect("idle slot index fits u32");
            self.slots.push(None);
            index
        });
        entry.heap_index = self.heap.len() as u32;
        self.slots[index as usize] = Some(entry);
        self.heap.push(index);
        self.up(self.heap.len() - 1);
        index
    }

    pub(super) fn remove(&mut self, index: u32) -> Option<Idle> {
        let entry = self.slots.get_mut(index as usize)?.take()?;
        let position = entry.heap_index as usize;
        let tail = self.heap.pop().expect("occupied slot has a heap entry");
        if position < self.heap.len() {
            self.heap[position] = tail;
            self.slots[tail as usize].as_mut().unwrap().heap_index = position as u32;
            let at = self.up(position);
            self.down(at);
        }
        self.free.push(index);
        Some(entry)
    }

    pub(super) fn first(&self) -> Option<(u32, u64)> {
        let &index = self.heap.first()?;
        Some((index, self.slots[index as usize].as_ref().unwrap().deadline))
    }

    fn deadline(&self, at: usize) -> u64 {
        self.slots[self.heap[at] as usize]
            .as_ref()
            .unwrap()
            .deadline
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        for at in [a, b] {
            self.slots[self.heap[at] as usize]
                .as_mut()
                .unwrap()
                .heap_index = at as u32;
        }
    }

    fn up(&mut self, mut at: usize) -> usize {
        while at > 0 {
            let parent = (at - 1) / 2;
            if self.deadline(parent) <= self.deadline(at) {
                break;
            }
            self.swap(at, parent);
            at = parent;
        }
        at
    }

    fn down(&mut self, mut at: usize) {
        loop {
            let left = 2 * at + 1;
            if left >= self.heap.len() {
                break;
            }
            let right = left + 1;
            let next = if right < self.heap.len() && self.deadline(right) < self.deadline(left) {
                right
            } else {
                left
            };
            if self.deadline(at) <= self.deadline(next) {
                break;
            }
            self.swap(at, next);
            at = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{Admission, Caps};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    fn entry(deadline: u64, admission: &Arc<Admission>) -> Idle {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        drop(client);
        Idle {
            stream,
            admitted: admission
                .admit_unvalidated(Caps {
                    total: 4096,
                    per_client: None,
                })
                .unwrap(),
            port: 80,
            deadline,
            heap_index: 0,
        }
    }

    #[test]
    fn arbitrary_remove_reuse_and_reordered_deadlines_keep_heap_exact() {
        let admission = Arc::new(Admission::new());
        let mut store = Store::default();
        let mut expected = Vec::new();
        for n in 0..257u64 {
            let deadline = (n * 71) % 257;
            let index = store.insert(entry(deadline, &admission));
            expected.push((index, deadline));
        }
        // Remove internal nodes, not just heap roots; reuse every removed slot.
        for &(index, _) in expected.iter().step_by(3) {
            drop(store.remove(index).unwrap());
        }
        expected.retain(|(index, _)| index % 3 != 0);
        for n in 0..86u64 {
            let deadline = 1000 - n * 3;
            let index = store.insert(entry(deadline, &admission));
            expected.push((index, deadline));
        }
        expected.sort_by_key(|e| e.1);
        for (_, deadline) in expected {
            let (index, actual) = store.first().unwrap();
            assert_eq!(actual, deadline);
            assert_eq!(store.remove(index).unwrap().deadline, deadline);
            assert!(
                store.remove(index).is_none(),
                "a duplicate event cannot release twice"
            );
        }
        assert!(store.first().is_none());
        assert_eq!(admission.open(), 0);
    }
}
