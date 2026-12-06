//! Our own compressors (caph-codec gzip, zlib, deflate, zstd, brotli), fed
//! the way the proxy streams a response: writes of any size with flushes in
//! between. A reference decoder must get back exactly the input, and for the
//! deflate family every flush must make all input so far decodable (a
//! streamed response must never hold bytes back from the client).
#![no_main]

use std::io::Read;

use caph_codec::{
    brotli::{BrotliEncoder, Level as BrotliLevel},
    deflate::Deflater,
    gzip::GzipEncoder,
    zlib::ZlibEncoder,
    zstd::{Level as ZstdLevel, ZstdEncoder},
};
use libfuzzer_sys::fuzz_target;

/// Everything a raw DEFLATE stream (or zlib's, with its header) yields so
/// far, finished or not.
fn inflate(data: &[u8], zlib: bool) -> Vec<u8> {
    let mut inflater = flate2::Decompress::new(zlib);
    let mut out = Vec::with_capacity(data.len() * 8 + 64);
    loop {
        let consumed = inflater.total_in() as usize;
        let before = out.len();
        let status = inflater
            .decompress_vec(&data[consumed..], &mut out, flate2::FlushDecompress::Sync)
            .expect("our DEFLATE stream is valid");
        if status == flate2::Status::StreamEnd || inflater.total_in() as usize == data.len() {
            if out.len() < out.capacity() || status == flate2::Status::StreamEnd {
                return out;
            }
        } else if inflater.total_in() as usize == consumed
            && out.len() == before
            && out.len() < out.capacity()
        {
            return out;
        }
        out.reserve(out.len() + 1024);
    }
}

trait Encoder {
    fn write(&mut self, input: &[u8], out: &mut Vec<u8>);
    fn flush(&mut self, out: &mut Vec<u8>);
    fn finish(&mut self, out: &mut Vec<u8>);
}

macro_rules! encoder {
    ($t:ty) => {
        impl Encoder for $t {
            fn write(&mut self, input: &[u8], out: &mut Vec<u8>) {
                <$t>::write(self, input, out)
            }
            fn flush(&mut self, out: &mut Vec<u8>) {
                <$t>::flush(self, out)
            }
            fn finish(&mut self, out: &mut Vec<u8>) {
                <$t>::finish(self, out)
            }
        }
    };
}
encoder!(GzipEncoder);
encoder!(ZlibEncoder);
encoder!(Deflater);
encoder!(ZstdEncoder);
encoder!(BrotliEncoder);

/// Streams `input` through `encoder` in the writes and flushes `plan`
/// describes; `prefix` checks a flushed stream decodes to all input so far.
fn stream(
    mut encoder: impl Encoder,
    input: &[u8],
    plan: &[u8],
    prefix: Option<&dyn Fn(&[u8]) -> Vec<u8>>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut written = 0;
    for (i, &step) in plan.iter().enumerate() {
        let take = (usize::from(step) * 37 + i).min(input.len() - written);
        encoder.write(&input[written..written + take], &mut out);
        written += take;
        if step & 1 == 1 {
            encoder.flush(&mut out);
            if let Some(decode) = prefix {
                assert_eq!(decode(&out), &input[..written], "a flush held bytes back");
            }
        }
        if written == input.len() {
            break;
        }
    }
    encoder.write(&input[written..], &mut out);
    encoder.finish(&mut out);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&plan_len, rest)) = data.split_first() else {
        return;
    };
    let (plan, input) = rest.split_at(usize::from(plan_len % 16).min(rest.len()));

    // gzip: a fixed 10-byte header (no FLG bits), then raw DEFLATE.
    let gunzip_prefix = |out: &[u8]| inflate(&out[10..], false);
    let out = stream(GzipEncoder::new(), input, plan, Some(&gunzip_prefix));
    let mut back = Vec::new();
    flate2::read::GzDecoder::new(&out[..])
        .read_to_end(&mut back)
        .expect("gzip decodes");
    assert_eq!(back, input, "gzip");

    let zlib_prefix = |out: &[u8]| inflate(out, true);
    let out = stream(ZlibEncoder::new(), input, plan, Some(&zlib_prefix));
    let mut back = Vec::new();
    flate2::read::ZlibDecoder::new(&out[..])
        .read_to_end(&mut back)
        .expect("zlib decodes");
    assert_eq!(back, input, "zlib");

    let deflate_prefix = |out: &[u8]| inflate(out, false);
    let out = stream(Deflater::new(), input, plan, Some(&deflate_prefix));
    let mut back = Vec::new();
    flate2::read::DeflateDecoder::new(&out[..])
        .read_to_end(&mut back)
        .expect("deflate decodes");
    assert_eq!(back, input, "deflate");

    for level in [ZstdLevel::Fast, ZstdLevel::Small] {
        let hint = (plan_len & 0x80 != 0).then_some(input.len() as u64);
        let out = stream(ZstdEncoder::new(hint, level), input, plan, None);
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(&out[..]).expect("zstd frame");
        let mut back = Vec::new();
        decoder.read_to_end(&mut back).expect("zstd decodes");
        assert_eq!(back, input, "zstd {level:?}");
    }

    for level in [BrotliLevel::Fast, BrotliLevel::Small] {
        let hint = (plan_len & 0x40 != 0).then_some(input.len() as u64);
        let out = stream(BrotliEncoder::new(hint, level), input, plan, None);
        let mut back = Vec::new();
        brotli_decompressor::Decompressor::new(&out[..], 4096)
            .read_to_end(&mut back)
            .expect("brotli decodes");
        assert_eq!(back, input, "brotli {level:?}");
    }
});
