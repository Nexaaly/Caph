//! Internal byte-sink abstraction so packet and frame writers can emit
//! directly into either a growable `Vec<u8>` (`poll_transmit`) or a
//! pre-allocated `&mut [u8]` slice (`poll_transmit_gso`) with zero heap
//! allocation and zero extra copy.

pub(crate) trait WriteBuf {
    fn len(&self) -> usize;
    fn as_mut_slice(&mut self) -> &mut [u8];
    fn push(&mut self, byte: u8);
    fn extend_from_slice(&mut self, data: &[u8]);
    fn resize_zero(&mut self, new_len: usize);
    fn truncate(&mut self, new_len: usize);
}

impl WriteBuf for Vec<u8> {
    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        Vec::as_mut_slice(self)
    }

    #[inline]
    fn push(&mut self, byte: u8) {
        Vec::push(self, byte);
    }

    #[inline]
    fn extend_from_slice(&mut self, data: &[u8]) {
        Vec::extend_from_slice(self, data);
    }

    #[inline]
    fn resize_zero(&mut self, new_len: usize) {
        Vec::resize(self, new_len, 0);
    }

    #[inline]
    fn truncate(&mut self, new_len: usize) {
        Vec::truncate(self, new_len);
    }
}

pub(crate) struct SliceBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceBuf<'a> {
    #[inline]
    pub(crate) fn new(buf: &'a mut [u8]) -> SliceBuf<'a> {
        SliceBuf { buf, len: 0 }
    }
}

impl WriteBuf for SliceBuf<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }

    #[inline]
    fn push(&mut self, byte: u8) {
        self.buf[self.len] = byte;
        self.len += 1;
    }

    #[inline]
    fn extend_from_slice(&mut self, data: &[u8]) {
        let end = self.len + data.len();
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
    }

    #[inline]
    fn resize_zero(&mut self, new_len: usize) {
        if new_len > self.len {
            self.buf[self.len..new_len].fill(0);
        }
        self.len = new_len;
    }

    #[inline]
    fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            self.len = new_len;
        }
    }
}
