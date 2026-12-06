#!/usr/bin/env bash
# Builds the Pingora entrant in Docker (pinned Rust on Debian bookworm, so the
# binary runs in debian:bookworm-slim) and prints the binary's path.
#   bench/pingora/build.sh
set -euo pipefail
cd "$(dirname "$0")"

IMAGE=rust:1.98.1-bookworm
locked=()
[ -f Cargo.lock ] && locked=(--locked)   # reproducible once the lockfile exists

# cmake is the only extra build dependency: libz-ng-sys (Pingora's zlib-ng
# compression) needs it. aws-lc-sys and ring build with the stock C compiler.
# Runs as root in the container, then hands target/ and Cargo.lock back to the
# caller, even on failure, so the host tree never ends up root-owned.
docker run --rm \
    -v "$PWD":/src -w /src \
    -v nb-pingora-cargo:/usr/local/cargo/registry -e DEBIAN_FRONTEND=noninteractive \
    "$IMAGE" \
    sh -c "apt-get update -qq && apt-get install -y -qq --no-install-recommends cmake >/dev/null \
        && cargo build --release ${locked[*]}; rc=\$?; \
        chown -R $(id -u):$(id -g) target Cargo.lock 2>/dev/null; exit \$rc" >&2

echo "$PWD/target/release/pingora-bench"
