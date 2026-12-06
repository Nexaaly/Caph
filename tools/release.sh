#!/bin/sh
# Builds a release binary with host filesystem paths remapped so compiled
# artifacts do not embed local workspace, Cargo, or rustup paths.
# Usage:
#   tools/release.sh                 # native host target
#   tools/release.sh aarch64         # ARM64 Linux via cargo-zigbuild (glibc 2.36)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

CARGO_HOME_DIR=${CARGO_HOME:-"$HOME/.cargo"}
RUSTUP_HOME_DIR=${RUSTUP_HOME:-"$HOME/.rustup"}

REMAP_RUST="--remap-path-prefix=$ROOT=/src/caph --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$RUSTUP_HOME_DIR=/rustup"
REMAP_C="-ffile-prefix-map=$ROOT=/src/caph -ffile-prefix-map=$CARGO_HOME_DIR=/cargo"

export CFLAGS="${CFLAGS:-} $REMAP_C"
export CXXFLAGS="${CXXFLAGS:-} $REMAP_C"

case "${1:-native}" in
    native)
        export RUSTFLAGS="${RUSTFLAGS:-} $REMAP_RUST"
        cargo build --release -p caph
        BIN="target/release/caph"
        ;;
    aarch64)
        export RUSTFLAGS="${RUSTFLAGS:-} -C target-cpu=neoverse-n1 $REMAP_RUST"
        cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.36 -p caph
        BIN="target/aarch64-unknown-linux-gnu/release/caph"
        ;;
    *)
        echo "usage: $0 [native|aarch64]" >&2
        exit 2
        ;;
esac

if strings "$BIN" | grep -Fq "$HOME"; then
    echo "error: host home path leaked into $BIN" >&2
    exit 1
fi
sha256sum "$BIN"
