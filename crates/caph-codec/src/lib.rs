//! Byte-level codecs on Rust std, shared by every other crate.
//!
//! - [`base64`]: standard and URL-safe base64 (RFC 4648) and PEM (RFC 7468).
//! - [`brotli`]: Brotli compression (RFC 7932), streaming, no static dictionary.
//! - [`deflate`]: DEFLATE compression (RFC 1951), streaming with sync flush.
//! - [`der`]: DER encoding and a strict reader for X.509 and PKCS #10.
//! - [`gzip`]: gzip framing and CRC-32 (RFC 1952).
//! - [`json`]: strict RFC 8259 / I-JSON parser and compact serializer (ACME, admin API, logs).
//! - [`time`]: HTTP dates (RFC 9110 IMF-fixdate) and RFC 3339 timestamps.
//! - [`zlib`]: zlib framing and Adler-32 (RFC 1950), the HTTP `deflate` coding.
//! - [`zstd`]: Zstandard compression (RFC 8878), streaming, window capped per RFC 9659.
//!
//! Crate-private helpers: `bits` (bit writer), `lz` (LZ77 match finder for zstd and Brotli),
//! `prefix` (length-limited Huffman code lengths).
//!
//! Nothing here does I/O or allocates beyond its output, so everything is unit-tested in place.

pub mod base64;
mod bits;
pub mod brotli;
pub mod deflate;
pub mod der;
pub mod gzip;
#[cfg(test)]
mod inflate;
pub mod json;
mod lz;
mod prefix;
pub mod time;
pub mod zlib;
pub mod zstd;

/// A test that needs an external tool (curl, h2spec, Pebble, reference
/// codecs, ...) calls this instead of running when the tool is missing. With
/// `CAPH_REQUIRE_TOOLS=1`, which `tools/gate.sh` sets, a missing tool fails
/// the test instead: a release is never built on a silently skipped test.
#[cfg(test)]
pub(crate) fn skip(reason: &str) {
    skip_unless_strict(
        reason,
        std::env::var_os("CAPH_REQUIRE_TOOLS").is_some_and(|v| v == "1"),
    );
}

#[cfg(test)]
fn skip_unless_strict(reason: &str, strict: bool) {
    if strict {
        panic!("{reason} (CAPH_REQUIRE_TOOLS=1: every tool-based test must run)");
    }
    eprintln!("skipped: {reason}");
}

#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "every tool-based test must run")]
    fn strict_mode_turns_a_skip_into_a_failure() {
        super::skip_unless_strict("no zstd binary", true);
    }

    #[test]
    fn without_strict_mode_a_skip_only_reports() {
        super::skip_unless_strict("no zstd binary", false);
    }
}
