#!/bin/sh
# The full gate before any deploy: formatting, lints, every test with no
# silent skips, verification crate compile check, and the RFC catalog.
# CAPH_REQUIRE_TOOLS=1 turns a missing dev tool (curl with HTTP/3, h2spec,
# Pebble, aioquic, reference codecs, fetched RFC texts) into a failure
# instead of a skipped test.
set -eu
cd "$(dirname "$0")/.."
# Builds go to the repository's own target/: /tmp is a size-capped tmpfs
# here, and a full test build overflowed it (the linker failed mid-gate).
export CAPH_REQUIRE_TOOLS=1

cargo fmt --check
(cd fuzz && cargo fmt --check)
(cd verification && cargo fmt --check)
cargo check --manifest-path verification/Cargo.toml
cargo clippy --all-targets -- -D warnings
cargo test
python3 tools/rfcs.py --check
echo "gate: all checks passed"
