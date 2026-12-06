# Kani verification

This is a development-only workspace, excluded from the shipping Cargo
workspace. It adds no runtime dependencies. The path attributes in
src/lib.rs include Caph's production source files directly; no reader
implementation is copied or replaced by a stub.

Install the version used for the retained experiment:

    cargo install --locked kani-verifier --version 0.68.0
    cargo kani setup

Run the seven established bounded proofs, retaining a fresh result directory:

    python3 tools/kani.py

Attempt the larger path and HTTP framing proofs too:

    python3 tools/kani.py --explore

The default timeout is 180 seconds per harness. A timeout, an unsupported
construct, an unwinding failure or an assertion failure produces a nonzero
exit status and keeps the log. Bounds are explicit in each proof; default
unwind is 1 so a forgotten loop bound cannot run without a limit. Unwinding,
reachability and default safety checks remain enabled.

The intentionally false control is run separately:

    cargo kani --manifest-path verification/Cargo.toml --harness control_quic_varint_always_uses_one_byte_false -Z concrete-playback --concrete-playback print

It must fail with the assertion that every QUIC integer uses one byte. This
checks that the verifier detects a false property, rather than validating
an empty or unreachable proof.

## Results from 2026-09-30

Kani 0.68.0 / CBMC 6.11.0 found a real shift overflow in the HPACK integer
reader. Its 12-byte counterexample reproduced with the ordinary Rust test
runner. The decoder now rejects encodings beyond its 32-bit implementation
length limit before shifting, as RFC 7541 section 5.1 requires. Regression
tests cover the primitive, the HPACK indexed-header caller and the QPACK
static-index caller. The before-fix logs and native replay are retained.

After that repair, seven proofs passed in a fresh run:

| Proof | Scope | Solver time |
| --- | --- | ---: |
| QUIC integer reader | All byte contents, input lengths 0–8 | 1.17 s |
| QUIC write/read round trip | All integers 0 through 2^62−1 | 1.72 s |
| QUIC cursor bounds | Input lengths 0–8; one varint then an arbitrary usize read length | 2.12 s |
| HTTP decimal parser | All byte contents, lengths 0–20; the implementation accepts at most 19 digits | 82.97 s |
| HTTP field characters | All 256 byte values; control rejection and token-character range | 0.62 s |
| HPACK integer reader | All byte contents, lengths 0–12, legal prefix widths 1–8 | 1.10 s |
| DER reader | All byte contents, lengths 0–16; one TLV read and result bounds | 2.96 s |

The 12-byte origin-path proof timed out at 180 seconds, both with unwind 48
and with 32. The full HTTP/1.1 conflicting-framing proof also timed out at
180 seconds. These attempts are inconclusive; they do not establish a bug
or a successful proof. The initial character proof needed a larger unwind
bound for a standard-library search loop; its corrected proof passed.

Whole caph-http and Caph code generation under Kani completed. Those
compatibility probes used only-codegen and are not proofs of either crate.
No complete async server harness was verified.

Each run writes its logs, bounds and source hashes to results/<time>/,
which git ignores. The 2026-09-30 evidence is kept locally in
results/20260930-initial/ and results/20260930-final/ (final log:
verified.log). Normal validation
also passed: 667 tests in the strict project gate, including external tools;
the HPACK regression tests passed under both debug and release profiles.

## Claim boundary

These are proofs of the stated properties for the stated inputs, using
Kani's Rust and standard-library models on x86_64. They do not prove the
whole HTTP implementation, unbounded parser inputs, async cancellation,
concurrent interleavings, the Linux FFI, TLS cryptography or ARM deployment
behavior. Kani does not currently verify async/await or concurrent behavior.
Keep fuzzing, interoperability tests, live workload checks and deployment
validation alongside these proofs.
