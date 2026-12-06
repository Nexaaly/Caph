//! Helpers shared by the fuzz targets: a cursor that turns the fuzzer's
//! bytes into choices and chunks, and the body-decoding loop.

use caph_http::h1::{Decoder, Step};

/// Reads choices and length-prefixed chunks from the fuzzer's input; runs
/// dry quietly.
pub struct Bytes<'a> {
    data: &'a [u8],
}

impl<'a> Bytes<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Bytes { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn u8(&mut self) -> Option<u8> {
        let (&first, rest) = self.data.split_first()?;
        self.data = rest;
        Some(first)
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    pub fn u64(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for _ in 0..8 {
            value = value << 8 | u64::from(self.u8()?);
        }
        Some(value)
    }

    /// Up to `n` bytes.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.data.split_at(n.min(self.data.len()));
        self.data = rest;
        head
    }

    /// A chunk prefixed by a one-byte length.
    pub fn chunk(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        Some(self.take(usize::from(n)))
    }

    /// A chunk prefixed by a two-byte length.
    pub fn chunk16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        Some(self.take(usize::from(n)))
    }

    pub fn rest(self) -> &'a [u8] {
        self.data
    }
}

/// Field names and values from the input: pairs of chunks, the name
/// squeezed into a lowercase token and the value into visible ASCII, so a
/// round trip through an encoder cannot fail on field validation.
pub fn fields(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    const TOKEN: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    let mut bytes = Bytes::new(data);
    let mut out = Vec::new();
    while let (Some(name), Some(value)) = (bytes.chunk(), bytes.chunk()) {
        if name.is_empty() {
            continue;
        }
        let name = name
            .iter()
            .map(|b| TOKEN[usize::from(*b) % TOKEN.len()])
            .collect();
        let value = value.iter().map(|b| 0x20 + b % 0x5f).collect();
        out.push((name, value));
    }
    out
}

/// Runs a body decoder over `input` to its end, checking it never claims
/// bytes it was not given and always makes progress.
pub fn drain_body(mut body: Decoder, mut input: &[u8]) {
    for _ in 0..input.len() * 2 + 16 {
        let Ok((used, step)) = body.decode(input) else {
            return;
        };
        assert!(
            used <= input.len(),
            "the decoder consumed bytes it was not given"
        );
        if let Step::Data(data) = step {
            assert!(data.len() <= used, "more data than consumed");
        }
        input = &input[used..];
        match step {
            Step::End => return,
            Step::NeedMore if input.is_empty() || used == 0 => {
                let _ = body.finish_at_eof();
                return;
            }
            _ => {}
        }
    }
    panic!("the body decoder made no progress");
}
