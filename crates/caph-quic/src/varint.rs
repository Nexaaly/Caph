//! QUIC variable-length integers (RFC 9000 section 16): the two top bits of
//! the first byte give the length (1, 2, 4 or 8 bytes), the rest is the
//! value in network byte order, up to 2^62 - 1.

use crate::buf::WriteBuf;

/// The largest value a varint can carry.
pub const MAX: u64 = (1 << 62) - 1;

/// Reads a varint from the front of `input`: the value and bytes used.
pub fn read(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        value = value << 8 | u64::from(b);
    }
    Some((value, len))
}

/// Bytes `value` takes in its shortest encoding.
pub fn size(value: u64) -> usize {
    match value {
        0..64 => 1,
        64..16_384 => 2,
        16_384..1_073_741_824 => 4,
        _ => 8,
    }
}

/// Appends `value` in its shortest encoding.
pub fn write(out: &mut Vec<u8>, value: u64) {
    write_to(out, value);
}

#[inline]
pub(crate) fn write_to(out: &mut impl WriteBuf, value: u64) {
    debug_assert!(value <= MAX);
    match size(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Writes `value` in exactly `len` bytes (for lengths patched in later).
pub fn write_fixed(out: &mut [u8], value: u64, len: usize) {
    let prefix: u64 = match len {
        1 => 0,
        2 => 1,
        4 => 2,
        _ => 3,
    };
    let bytes = (value | prefix << (len * 8 - 2)).to_be_bytes();
    out[..len].copy_from_slice(&bytes[8 - len..]);
}

/// A cursor over a byte slice that reads QUIC fields, failing on truncation.
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Reader<'a> {
        Reader { input, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    pub fn varint(&mut self) -> Option<u64> {
        let (value, used) = read(&self.input[self.pos..])?;
        self.pos += used;
        Some(value)
    }

    pub fn u8(&mut self) -> Option<u8> {
        let b = *self.input.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    pub fn u32(&mut self) -> Option<u32> {
        let bytes = self.bytes(4)?;
        Some(u32::from_be_bytes(bytes.try_into().expect("4 bytes")))
    }

    pub fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let bytes = self.input.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    /// A varint length, then that many bytes.
    pub fn prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.varint()?).ok()?;
        self.bytes(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9000_appendix_a1_samples() {
        assert_eq!(
            read(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
            Some((151_288_809_941_952_652, 8))
        );
        assert_eq!(read(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        assert_eq!(read(&[0x7b, 0xbd]), Some((15_293, 2)));
        assert_eq!(read(&[0x25]), Some((37, 1)));
        assert_eq!(read(&[0x40, 0x25]), Some((37, 2)), "non-minimal is allowed");
        assert_eq!(read(&[0x7b]), None, "truncated");
    }

    #[test]
    fn writes_the_shortest_form_and_round_trips() {
        for value in [0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, MAX] {
            let mut out = Vec::new();
            write(&mut out, value);
            assert_eq!(out.len(), size(value));
            assert_eq!(read(&out), Some((value, out.len())));
        }
        let mut fixed = [0u8; 4];
        write_fixed(&mut fixed, 37, 2);
        assert_eq!(&fixed[..2], &[0x40, 0x25]);
        write_fixed(&mut fixed, 494_878_333, 4);
        assert_eq!(fixed, [0x9d, 0x7f, 0x3e, 0x7d]);
    }
}
