//! A receive buffer with a read cursor, and the per-thread pool its memory
//! comes from.
//!
//! Consuming bytes advances `start` instead of shifting memory, and the buffer
//! compacts only when the unread part is small relative to the wasted prefix.
//!
//! Memory is taken on the first read, not when the buffer is created, and
//! goes back to a small per-thread pool on [`RecvBuf::release`] (a connection
//! going idle between requests) or on drop. An idle keep-alive connection
//! then holds no buffer at all, as nginx frees its header buffer between
//! requests, and a busy one reuses pooled memory, so steady-state requests
//! never call the allocator.

use std::{cell::RefCell, io};

use tokio::io::AsyncRead;

/// The size of a pooled buffer: a full TLS record, or several request heads.
pub const POOLED: usize = 16 * 1024;
/// Pooled buffers kept per thread; beyond that they are freed.
const POOL_PER_THREAD: usize = 64;

thread_local! {
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn take_pooled() -> Vec<u8> {
    POOL.with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(POOLED))
}

/// Keeps `buf` for the next connection on this thread if it has the pooled
/// size (a buffer grown for a large head or body is freed instead).
fn give_back(mut buf: Vec<u8>) {
    if buf.capacity() != POOLED {
        return;
    }
    buf.clear();
    #[cfg(feature = "idle-profile")]
    if std::env::var_os("CAPH_PROFILE_NO_POOL").is_some() {
        return;
    }
    // `try_with`: during thread teardown the pool may already be gone.
    let _ = POOL.try_with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < POOL_PER_THREAD {
            pool.push(buf);
        }
    });
}

/// A byte buffer from the pool for one short job, such as serializing a
/// request head; it goes back to the pool when dropped.
#[derive(Debug)]
pub struct Scratch(Vec<u8>);

impl Scratch {
    pub fn take() -> Scratch {
        Scratch(take_pooled())
    }
}

impl std::ops::Deref for Scratch {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl std::ops::DerefMut for Scratch {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        give_back(std::mem::take(&mut self.0));
    }
}

#[derive(Debug, Default)]
pub struct RecvBuf {
    data: Vec<u8>,
    start: usize,
}

impl Drop for RecvBuf {
    fn drop(&mut self) {
        give_back(std::mem::take(&mut self.data));
    }
}

impl RecvBuf {
    /// Gives the memory back while nothing is buffered, as a connection goes
    /// idle; the next read takes a pooled buffer again.
    pub fn release(&mut self) {
        if self.is_empty() && self.data.capacity() > 0 {
            self.start = 0;
            give_back(std::mem::take(&mut self.data));
        }
    }

    /// Bytes of memory held (for tests and accounting).
    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }

    /// The unread bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    pub fn len(&self) -> usize {
        self.data.len() - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn consume(&mut self, n: usize) {
        assert!(n <= self.len(), "consumed more than buffered");
        self.start += n;
        if self.start == self.data.len() {
            self.data.clear();
            self.start = 0;
        }
    }

    /// Removes and returns every unread byte (for handing leftovers to a tunnel).
    pub fn take_all(&mut self) -> Vec<u8> {
        let rest = self.data.split_off(self.start);
        self.data.clear();
        self.start = 0;
        rest
    }

    /// Appends with `read`, a synchronous read into the given buffer's spare
    /// capacity (at least MIN_READ bytes of it), after taking a pooled buffer
    /// if none is held. For a socket already known to be readable.
    pub fn read_with(
        &mut self,
        read: impl FnOnce(&mut Vec<u8>) -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.prepare();
        if self.data.capacity() - self.data.len() < crate::io::MIN_READ {
            self.data.reserve(crate::io::MIN_READ);
        }
        read(&mut self.data)
    }

    fn prepare(&mut self) {
        if self.data.capacity() == 0 {
            self.data = take_pooled();
        } else if self.start > 0 && self.start >= self.data.len() / 2 {
            self.data.drain(..self.start);
            self.start = 0;
        }
    }

    /// Reads once from `reader`, appending to the unread bytes. Returns the
    /// number of bytes read; 0 means EOF.
    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<usize> {
        self.prepare();
        crate::io::read_buf(reader, &mut self.data).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_buffers_hold_no_memory_and_come_from_the_pool() {
        let mut buf = RecvBuf::default();
        assert_eq!(buf.capacity(), 0, "nothing until the first read");
        buf.data = take_pooled();
        buf.data.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        let pointer = buf.data.as_ptr();
        buf.release();
        assert_ne!(buf.capacity(), 0, "unread bytes are kept");
        buf.consume(buf.len());
        buf.release();
        assert_eq!(buf.capacity(), 0, "an idle connection holds nothing");
        let again = take_pooled();
        assert_eq!(again.as_ptr(), pointer, "the same memory, reused");
        give_back(again);
        // A buffer grown past the pooled size is freed, not pooled.
        let mut grown = Vec::with_capacity(POOLED * 4);
        grown.push(1);
        give_back(grown);
        assert_eq!(take_pooled().capacity(), POOLED);
    }

    #[test]
    fn a_synchronous_read_fills_a_pooled_buffer() {
        let mut buf = RecvBuf::default();
        let n = buf
            .read_with(|data| {
                assert!(data.capacity() - data.len() >= crate::io::MIN_READ);
                data.extend_from_slice(b"GET /");
                Ok(5)
            })
            .unwrap();
        assert_eq!((n, buf.as_slice()), (5, &b"GET /"[..]));
        assert_eq!(buf.capacity(), POOLED, "a pooled buffer, not a new one");
    }

    #[test]
    fn consume_and_take() {
        let mut buf = RecvBuf::default();
        buf.data.extend_from_slice(b"hello world");
        buf.consume(6);
        assert_eq!(buf.as_slice(), b"world");
        assert_eq!(buf.take_all(), b"world");
        assert!(buf.is_empty());
        buf.data.extend_from_slice(b"ab");
        buf.consume(2);
        assert_eq!(
            (buf.start, buf.data.len()),
            (0, 0),
            "fully consumed buffers reset"
        );
    }

    #[test]
    fn reads_compact_the_consumed_prefix() {
        crate::io::test_util::block_on(async {
            let mut buf = RecvBuf::default();
            buf.data.extend_from_slice(b"0123456789");
            buf.consume(8);
            let mut source: &[u8] = b"more";
            buf.read_from(&mut source).await.unwrap();
            assert_eq!(buf.as_slice(), b"89more");
            assert_eq!(buf.start, 0);
        });
    }
}
