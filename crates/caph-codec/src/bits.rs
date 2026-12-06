//! Bit-level output shared by the DEFLATE, zstd and Brotli encoders. All
//! three pack bits least significant first into bytes written forward.

#[derive(Default)]
pub(crate) struct BitWriter {
    acc: u64,
    count: u32,
    pub(crate) out: Vec<u8>,
}

impl BitWriter {
    /// Appends the low `n` bits of `value`, least significant first.
    pub(crate) fn put(&mut self, value: u32, n: u32) {
        debug_assert!(n <= 32 && (n == 32 || value >> n == 0));
        self.acc |= u64::from(value) << self.count;
        self.count += n;
        while self.count >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.count -= 8;
        }
    }

    pub(crate) fn align(&mut self) {
        if self.count > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.count = 0;
        }
    }

    /// Bits written so far, including the partial byte.
    pub(crate) fn bit_len(&self) -> usize {
        self.out.len() * 8 + self.count as usize
    }

    /// Appends everything `other` holds, at this writer's bit position.
    pub(crate) fn append(&mut self, other: &BitWriter) {
        for &byte in &other.out {
            self.put(u32::from(byte), 8);
        }
        if other.count > 0 {
            self.put(other.acc as u32, other.count);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.acc = 0;
        self.count = 0;
        self.out.clear();
    }
}
