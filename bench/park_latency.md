# Park latency instrumentation

Fixed-rate park/wake latency instrumentation and attribution harness for the
`idle-profile` feature.

## Sources and meanings

- `crates/caph-proxy/src/idle.rs`: `idle-profile`-only sidecar. `Idle` fields are
  unchanged. Default builds contain no new clock/counter/peek/wrapper operations.
- `bench/park_latency.py`: stdlib fixed-request-rate driver, strict HTTP/1.1 200,
  exact Content-Length and expected body checks. No retries/reconnections hide errors.
- `bench/test_park_latency.py`: small protocol/fraction/rate/probe fixtures.

Each worker registry uses one monotonic epoch. Records carry registry ID, park
sequence ID and peer socket address. Dual-stack IPv4 peers are normalized.
`park_ns` is recorded after slot insertion, before epoll registration.
`wake_ns` is recorded after epoll returns and the slot is removed and a
non-consuming peek classifies data/EOF/error. It is NOT packet arrival time.
`spawn_ns` is immediately before returning the wrapper for tokio::spawn.
`start_ns` is the wrapper's first poll, before polling serve_plain.

Separate durations:

- park-to-wake: parked residence, including any delay before observing readiness;
- wake-to-spawn: registry batch processing and stream re-registration;
- spawn-to-start: observed task scheduling delay, plus wrapper/spawn setup cost.

All park/wake/data-wake/EOF-wake/error-wake/spawn/start/discard counts are exact
registry totals. Detail is the **first 4096 parks per registry**, not a random
sample. At most 8192 detail lines per registry lifetime; one count and layout
line per two seconds, plus a count flush on shutdown. Buffered detail/state is
bounded. Output goes to stdout, not the application logger. It can still block;
redirect stdout to a regular file, not a slow pipe.

Fractions use unique driver connections as denominator, not requests or park
cycles. EOF/error wakes do not count as request wakes. Once details are capped,
missing counts/records occur, or summaries do not match detail, fractions are
reported as lower/upper bounds rather than exact population claims. Data-wake
counts must match attributed data-start records in every registry. A data-ready
socket closed before spawning has no start record, so its missing attribution
keeps the fraction conservative, even when all park/start counts match. Dedicated
probes must have a server park record before sending their second request.
The driver reports fixed-pool attribution separately from parked-probe attribution.

## Matched baseline/candidate/baseline procedure

1. Build baseline and candidate in separate build directories from their
   intended sources. Both must include **the identical `idle.rs` instrumentation**
   and `--features idle-profile`:

   ```sh
   cargo build -p caph --release --features idle-profile --target-dir /tmp/caph-main-profile
   # In candidate source tree, same instrumentation:
   cargo build -p caph --release --features idle-profile --target-dir /tmp/caph-new-profile
   ```

   Never treat the current dirty tree as an untouched baseline. Record revisions,
   patches, binary SHA256, compiler versions and environment for both artifacts.
2. Use identical Caphfile, origin, expected response body, idle/header limits,
   access logging disabled and `CAPH_PROFILE_BURST_MS=10` (or the same explicit
   chosen value) for all runs. Keep origin alive and warmed identically.
3. Restart the server for **each** run with a fresh stdout file. Run in order
   main-1, new, main-2, with identical warm-up. Pin origin, proxy, and driver
   to separate physical cores (keep sibling hardware threads unused on proxy
   cores) and avoid competing host workloads.

   ```sh
   CAPH_LOG=warn CAPH_PROFILE_BURST_MS=10 taskset -c 4-7 \
     /tmp/caph-main-profile/release/caph run --config /absolute/path/Caphfile \
     > /tmp/caph-main-1.stdout 2> /tmp/caph-main-1.stderr
   ```

   Start/stop is main-owned; gracefully stop and wait for the old process before
   switching artifacts. Repeat with candidate, then baseline again.
4. For each fresh server (change label and log path):

   ```sh
   taskset -c 8-15,24-31 python3 bench/park_latency.py --load-approved \
     --url http://127.0.0.1:8005/ --host bench.local \
     --body-file /absolute/path/expected-body \
     --profile-log /tmp/round4-main-1.stdout --output /tmp/round4-main-1.json \
     --rate 40000 --duration 10 --connections 256 --probes 16 --park-ms 100
   ```

   This is **40000 requests/sec over a fixed pool**, not 40000 new TCP
   connections/sec. The existing oha scenario likewise uses `-q 40000 -c 256
   --latency-correction`. This Python driver does not replace oha tail results:
   use oha for matched latency comparisons and this driver for attributable
   connections/probes. Do not combine simultaneous unrelated load runs.
5. Driver JSON includes all errors/dropped arrivals, offered and completed counts,
   latency from scheduled arrival (including queue lag), schedule lag, explicit
   fraction bounds, server records and host snapshots every ~0.5s. Host records
   include per-CPU/process counters, affinity, load, PSI, memory and swap counters.
   Inspect scheduling lag and dropped arrivals; if Python cannot deliver the
   matched rate, the run is invalid, not evidence about the server. Nonzero exit
   means invalid/fatal response, rate, or probe validation. Host sampling itself
   adds overhead, kept identical across runs and read in a background thread.

## Limits

40k/s diagnostics ran, but no statistically established latency improvement or dedicated CPU isolation has been demonstrated. The same-binary no-parking control looked better in one quieter sandwich, but a five-pair comparison stopped on insufficient completed requests; do not claim causation from the single runs.
The sidecar lock, peek, clocks, formatting and stdout alter profile-build timing.
Kernel readiness-to-poller scheduling is not measured separately. Monotonic
server epochs are per registry; client clocks are not directly aligned to them.
A wake may contain peer data that is not a full request. Details from close/error
paths may have no start row. Registry shutdown/runtime cancellation can lose
buffered records; the driver discloses incomplete coverage instead of pretending
it measured an exact fraction. The first-4096 sample can be biased toward startup.
Single main/new/main is a diagnostic sequence, not a statistical performance proof.
