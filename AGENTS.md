# Working on Caph

Caph is an open-source reverse proxy, load balancer and automatic-HTTPS server by Nexaaly, written in Rust
for Linux. Read this file first, then [ARCHITECTURE.md](ARCHITECTURE.md) for how a request flows
through the code. The phased build plan lives in `docs/plan.md`.

## Rules that are not negotiable

1. **Dependency policy.** Runtime crates are tokio, rustls and aws-lc-rs, pinned with `=` in the root
   `Cargo.toml`. Everything else is our own code on Rust std. `crates/caph/tests/deps_allowlist.rs`
   fails the build on any other dependency. Missing OS calls get our own `extern "C"` declarations in
   `caph-sys`; never add `libc`, `socket2`, `bytes`, `serde`, `hyper` or similar. Dev-only tools that never
   ship (oha, h2spec, aioquic, Pebble, cargo-fuzz in the excluded `fuzz/` workspace) are fine.
2. **No tokio macros.** Use `caph_http::io` helpers (`read_buf`, `write_all`, `race`) and build runtimes by
   hand. `select!` does not exist here; audit cancellation at every `race`.
3. **Cite the RFC** in a comment wherever a rule is not obvious (for example
   `// RFC 9112 section 6.3: Transfer-Encoding overrides Content-Length`). Local texts are in `docs/rfc/`
   after `python3 tools/rfcs.py --fetch`.
4. **Fail closed.** Anything ambiguous in a request (framing, paths, hosts) is rejected, never guessed.
   See the invariants in ARCHITECTURE.md before touching parsing, routing or forwarding.
5. **Every unsafe block needs a `// SAFETY:` comment** (enforced by clippy).
6. **No unsupervised long-lived task.** A loop meant to run for the life of the process (accept loops,
   endpoints, the ACME manager, the admin socket, the watchdog) is started with
   `caph_proxy::supervise::supervise`, never a bare `tokio::spawn`, and calls `beat()` on its heartbeat
   every iteration. A panic then restarts it with backoff and shows in `caph status`, instead of
   silently ending renewals or leaving a port unanswered. Per-connection tasks stay plain spawns.
7. **Semantic Versioning.** Follow [SemVer 2.0.0](https://semver.org/) for every release, using the
   workspace version in `Cargo.toml` as the source of truth. Declare and maintain the public interface
   described in [docs/releases.md](docs/releases.md). Never reuse a released version for changed code;
   retain the version, source revision and binary SHA-256 with release and deployment evidence.
   Before 1.0.0, use patch releases for compatible fixes and minor releases for features or breaking
   changes, documenting every break. From 1.0.0, incompatible changes require a major bump, compatible
   additions or deprecations a minor bump, and compatible fixes a patch bump. Build metadata never
   replaces a required release bump.

## Commands

```sh
tools/gate.sh                                          # before ANY deploy: fmt, clippy, all tests, rfcs --check, strict (no silent skips)
cargo test                                             # unit + integration tests, incl. the dependency allowlist
cargo clippy --all-targets -- -D warnings              # must be clean
cargo fmt                                              # rustfmt defaults
python3 tools/rfcs.py --check                          # RFC catalog is current and nothing we rely on is obsolete
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.36   # ARM64 Linux build
go install github.com/summerwind/h2spec/cmd/h2spec@latest   # dev-only: enables the HTTP/2 conformance test
pip install aioquic                                          # dev-only: enables the QUIC interoperability test (curl with HTTP3 runs tests/h3.rs)
go install github.com/letsencrypt/pebble/v2/cmd/pebble{,-challtestsrv}@latest   # dev-only: enables the ACME test
go install google.golang.org/grpc/interop/{server,client}@latest   # dev-only: the gRPC test; rename to grpc-interop-{server,client} in ~/go/bin
docker pull crossbario/autobahn-testsuite                   # dev-only: WebSocket conformance through the proxy (tests/autobahn.rs)
python3 tools/caddy_equivalence.py --caph target/release/caph   # Caddy parity gate (Docker)
cd fuzz && python3 seeds.py && cargo +nightly fuzz run h2_server -- -fork=4 -max_total_time=600   # dev-only fuzzing; `cargo fuzz list` names all targets
```

## Where to change things

| Task | Start here |
|---|---|
| Add or change a Caphfile directive | Public names and exact compatibility aliases: `crates/caph-config/src/names.rs`; compile site directives in `directives.rs` (global options: `global.rs`, `reverseProxy` and its options: `proxy.rs`, comma separated app addresses: `upstreams.rs`, `rateLimit`: `ratelimit.rs`), then the handler in `caph-proxy/src/server.rs`; recipe in ARCHITECTURE.md |
| HTTP/1.1 parsing or framing | `crates/caph-http/src/h1/` (`head.rs`, `body.rs`, `write.rs`) |
| HTTP/2 wire rules (frames, streams, flow control, limits) | `crates/caph-http/src/h2/` (`server/` state machine with `tests.rs`, `frame.rs`); HPACK in `hpack/` |
| HTTP/2 upstream client state machine | `crates/caph-http/src/h2/client/` (`mod.rs` state and frame loop, `frames.rs` inbound frames, `validation.rs` response fields, `app.rs` outbound requests, `tests.rs` in-memory exchanges, `tests/hostile.rs` crafted frames); shared `h2/frame.rs` and `hpack/` |
| HTTP/2 to upstreams, gRPC (`h2c://`, `h2c+unix:`, `transport http2`) | `crates/caph-proxy/src/h2up/` (`mod.rs` pooled connection + driver + `RequestFields`, `stream.rs` upload/download per request, `exchange.rs` the proxy flow, full duplex); pool slots in `upstream.rs`; end to end in `tests/grpc.rs` (gRPC's interop suite: `grpc-interop-server`/`-client` from grpc-go, in ~/go/bin), `tests/h2_upstream.rs`, and `tests/unix_upstream.rs` |
| Request field rules shared by HTTP/2 and HTTP/3 | `crates/caph-http/src/fields.rs` (validation, rebuilding the HTTP/1.1 head, trailers) |
| Shared response cache (`cache`) | in the proxy: `crates/caph-proxy/src/cache/` (`mod.rs`: lookup, `serve` for hits, `Hooks` that `forward::exchange` and `h2up/exchange.rs` call, `Tee`; `background.rs`: the stale-while-revalidate refresh with its `Discard` client), registry per site in `runtime.rs` (`Caches`), end to end in `caph-proxy/tests/cache.rs`; directive in `caph-config/src/cache.rs`. The crate: `crates/caph-cache/src/`: `directives.rs` (Cache-Control), `key.rs` (the primary key, borrowed lookups), `entry.rs` (what is stored, freshness, Vary, 304), `fields.rs` (the stored field block), `served.rs` (answering a hit or stale entry, Cache-Status), `store.rs` (sharded CLOCK store), `store/fill.rs` (streaming fill, collapsed requests), `store/invalidation.rs` (unsafe-method invalidation), `tests.rs` and `tests/storage.rs`; `tests/alloc.rs` proves a hit allocates nothing; RFC 9111, 5861 and 9211 |
| HTTP/2 connections | `crates/caph-proxy/src/h2/mod.rs` (driver with inline static fast path via `recv_with_fast_path` and `send_preencoded`); conformance via `tests/h2.rs` (curl, h2spec) |
| A stream of HTTP/2 or HTTP/3 as `Downstream` | `crates/caph-proxy/src/mux.rs` (`MuxStream`, `Command`, `Shared`) |
| QUIC transport (packets, frames, keys, recovery, streams, Retry, connection) | `crates/caph-quic/src/` (`conn/` state machine with `tests.rs`, `endpoint.rs` routing, `retry/` stateless Retry packets, tokens, and replay filter, `crypto.rs`, `recovery.rs`, `cc.rs`, `streams/`); interop via `tests/aioquic.rs` |
| HTTP/3 wire rules and QPACK | `crates/caph-http/src/h3/` (`server.rs` with `server/tests.rs`, `frame.rs`); `qpack/` (zero-capacity table) |
| HTTP/3 connections (per worker QUIC reactors, GSO, inline fast path, `Alt-Svc`) | `crates/caph-proxy/src/h3/` (`mod.rs` shared port state and entrypoints, `reactor.rs` single task per worker reactor with `recvmmsg`/`sendmmsg`, `tx.rs` GSO slab and fallback, `conn.rs` per connection state and inline static fast path); end to end via `tests/h3.rs` (curl `--http3-only`); abuse via `tests/h3_rapid_reset.rs` (aioquic attack client) |
| Path canonicalization | `crates/caph-http/src/uri.rs` |
| Load balancing, pools, health, Unix upstreams | policies in `crates/caph-proxy/src/balance.rs`; choosing and connecting per request, retries, breaker accounting in `acquire.rs`; circuit breaker in `health.rs`; active checks (`healthCheck /path`, default `localhost` probe host for Unix sockets) in `checks.rs`, e2e in `tests/health.rs`; pools and TCP/Unix dialing in `upstream.rs`; one upstream connection (TCP plain, TLS, or `UpstreamStream::Unix`) and `https://` upstream settings in `upconn.rs`; Unix upstream parsing in `caph-config/src/values.rs` and `caddy/proxy.rs`, e2e in `tests/unix_upstream.rs` |
| Connection caps (`max_connections`, per client share) | `crates/caph-proxy/src/admission.rs`; admitted in `server.rs::accept_on` (TCP) and `h3/reactor.rs` plus `h3/conn.rs::claim_share` (QUIC); end to end in `tests/limits.rs` |
| Per visitor request rate limiting (`rateLimit`) | `crates/caph-proxy/src/ratelimit.rs` (64 shard cache line padded 8 way set associative exact integer GCRA engine, `RateLimiters` reload registry, zero allocation `resolve_visitor` trusted proxy walk); directive and shadowed rule warnings in `caph-config/src/ratelimit.rs` and `compile.rs`; wired pre route and post `rewrite` in `caph-proxy/src/server.rs` and `runtime.rs`; `rate_limits` in `caph/src/status.rs`; end to end in `tests/rate_limit.rs` |
| Slow attack defenses (Slowloris, R.U.D.Y., Slow Read, Sockstress) | `crates/caph-proxy/src/slow.rs` (32 byte `RateWatch` capped credit leaky bucket and watched write helpers); Linux `TCP_USER_TIMEOUT` and `SO_LINGER` abort FFI in `caph-sys/src/socket.rs`; `timeouts { minBodyRate ... }` in `caph-config/src/{global,values,model}.rs`; chunked extension and trailer caps in `caph-http/src/h1/body.rs`; WebSocket per direction write stall tracking in `caph-http/src/io.rs`; QUIC hard handshake deadline in `caph-quic/src/conn/`; H2/H3 header deadlines and slow read enforcement in `caph-http/src/{h2,h3}/server*`, `caph-proxy/src/{server,conn,pump,splice,forward,h1up}.rs`, `h2up/exchange.rs`, `h2/mod.rs`, `h3/conn.rs`, `cache/mod.rs`; adversarial suite in `tests/slow_attacks.rs`; host sysctl and nftables guidance in `deploy/README.md` |
| Protocol and proxy security hardening (PortSwigger classes) | `crates/caph-http/src/{h1/head,uri}.rs`, `h2/server/`, `h3/server.rs`, `caph-cache/src/{entry,key}.rs`, `caph-files/src/resolve.rs`, `caph-config/src/directives.rs`, `caph-proxy/src/{server,h1up,forward,h2up/exchange,headers,mux}.rs`, `cache/{mod,background}.rs`; adversarial end to end regression suite in `caph-proxy/tests/portswigger_security.rs` |
| Global options (`{ ... }` block) | `crates/caph-config/src/global.rs` |
| Memory retained after a connection burst | `crates/caph/src/memory.rs` (supervised reclaim after a sustained drop in admitted connections); `caph-sys/src/memory.rs` (per-process transparent huge pages disabled before threads start; GNU libc `malloc_trim`, best effort, on a blocking thread) |
| Forwarding a request and response | `crates/caph-proxy/src/forward.rs`; sending the request and reading the final head in `h1up.rs`; streaming bodies (framing, compression) in `pump.rs`; zero-copy large bodies in `splice.rs` (FFI `pipe2`/`splice` in `caph-sys`) |
| Which headers cross the proxy | `crates/caph-proxy/src/headers.rs` |
| WebSocket tunnels | the upgrade in `websocket.rs::tunnel`, the byte relay in `caph-http/src/io.rs::copy_bidirectional` (each direction ends on its own); conformance via `tests/autobahn.rs` (Autobahn, direct vs through Caph). Over HTTP/2 and HTTP/3 (extended CONNECT): validation and rebuild in `caph-http/src/fields.rs`, the key in `caph-proxy/src/websocket.rs`, the stream as a byte stream in `mux_io.rs`; end to end in `tests/websocket_mux.rs` (Python h2, aioquic, websockets) |
| Reload and the live config snapshot | `crates/caph-proxy/src/runtime.rs` |
| Accept loop, keep alive, routing | `crates/caph-proxy/src/server.rs` (including shared static fast path gates in `try_fast_static` and HTTP/1.1 `send_static_head_and_body` wiring) |
| Synchronous HTTP/1.1 turn engine and per worker slab reactor | `crates/caph-proxy/src/h1_turn.rs` (single pass borrowed `RequestHeadRef` turns, `BatchDateCache`, `FastHostCache`, worker `TurnScratch`, at most once transactional outcomes), `crates/caph-proxy/src/h1_reactor.rs` (`PlainH1Reactor` per worker epoll slab with 128 byte `HotSlot`, generation tagged persistent `EPOLLIN \| EPOLLRDHUP`, bounded request and wall time budgets, quiet window handoff to `idle.rs`), epoll and `send_nonblocking` FFI in `crates/caph-sys/src/lib.rs` |
| Keep-alive parking (the quiet window, warm and cold parked sockets) | `crates/caph-proxy/src/server.rs` (`serve_plain`, `quiet_window`), `conn.rs` (`read_head_park`, `Quiet`), `idle.rs` (per-worker registry task, cold tier), `idle_warm.rs` (warm tier), `idle_store.rs` (deadline heap); epoll and recv FFI in `caph-sys`; tests `tests/idle_park.rs`, `conn_deadline_tests.rs`, `tests/h1_cost.rs` (no allocation per request); memory per idle socket `bench/bench.py --scenarios idle` |
| Bound sockets per port, reload of listeners | `crates/caph-proxy/src/listeners.rs`; thread-per-core workers (`SO_REUSEPORT`, per-worker runtimes) in `workers.rs` |
| Responses we generate (respond, redirect, errors) | `crates/caph-proxy/src/local.rs` |
| In process module handlers (`module`) | `crates/caph-proxy/src/module.rs` (`Module`, `Module::accepts_empty_headers`, `ModuleRegistry`, `ModuleRequest`, `ModuleResponse`, guarded `invoke_*` helpers, bounded thread local `MODULE_SCRATCH_POOL`), `crates/caph/src/lib.rs` (`main_with_modules`), wired in `h1_turn.rs`, `server.rs`, `h2/mod.rs`, `h3/conn.rs`, `runtime.rs`, and `caph/src/commands.rs` (`caph check`); end to end in `caph-proxy/tests/modules.rs` |
| CLI and process setup | `crates/caph/src/lib.rs` (invoked by `crates/caph/src/main.rs`), `cli.rs`, `admin.rs` (socket and requests); what `status` reports in `status.rs`; `check`'s DNS setup advice in `dnscheck.rs` |
| Bash completion and CLI setup | `crates/caph/src/completion/` (embedded `bash.bash`, user-owned installation and startup block); `commands.rs` owns one-shot CLI handlers; `caph-sys/src/identity.rs` supplies the effective UID. First-use setup is limited to non-root ordinary commands in a Bash terminal; serving, help/version, translation and machine output skip it. Guide: `docs/bash-completion.md` |
| Zero downtime binary upgrade | `crates/caph/src/handover.rs` (Handover V2 per worker TCP and UDP descriptor manifest plus V1 rolling adoption, exec, ready channel), `lib.rs` (control and drain), `caph-proxy/src/listeners.rs` (export and adopt per worker TCP and UDP sockets behind `quic_gate`), `caph-sys/src/lib.rs` (fcntl FD_CLOEXEC), end to end in `crates/caph/tests/upgrade.rs` |
| Benchmarks | `bench/bench.py` (six proxies, cgroup CPU/memory, non-2xx as errors), `summarize.py`, configs in `bench/conf/`, Pingora entrant in `bench/pingora/`; method and results in `bench/README.md` |
| Deploying (systemd unit, firewall, install script) | `deploy/` (`README.md`) |
| Caphfile user reference | `docs/caphfile.md` (update it with every directive change) |
| Caphfile beginner guide and examples | `docs/getting-started.md`, `examples/`; preferred names are camelCase (`reverseProxy`, `serveFiles`, `healthCheck`) and comma-separated app addresses |
| Caphfile file layout and practical setup | `docs/configuration.md`, `examples/production.Caphfile`; the full option reference stays in `docs/caphfile.md` |
| `import` of other Caphfiles | `crates/caph-config/src/include.rs` |
| Caddyfile translation (`import-caddy`) | `crates/caph-config/src/caddy.rs` (translation and ordering); `caddy/parse.rs` (Caddy syntax), `caddy/proxy.rs` (reverse proxy options), `caddy/words.rs` (matchers, snippets, placeholders and quoting); `caddy/tests.rs` holds the production Caddyfile |
| Logs, access log, metrics, flight recorder, anomaly registry, panic hook | `crates/caph-obs/src/` (`log.rs`, `trace.rs`); admin endpoints in `crates/caph/src/admin.rs` |
| Alerts (`alert`, `caph alert-test`, unclean-exit marker) | reporting in `crates/caph-obs/src/alert.rs` (`event` for one-offs; every `Blame::Ours` anomaly is one; `raise`/`clear` for conditions such as a failing health check or broken DNS validation); policy, formats (ntfy, Slack, Discord, JSON), delivery and the `running` marker in `crates/caph/src/alerts.rs`; directive in `caph-config/src/global.rs`; end to end in `crates/caph/tests/alerts.rs` |
| JSON, dates, base64, DER, compression | `crates/caph-codec/src/` |
| TLS handshakes, Linux kTLS offload, certificate store, rustls configs, live file reload | `crates/caph-tls/src/` (`stream.rs`, `ktls.rs`, `store.rs`, `config.rs`) and Linux kTLS UAPI syscalls in `crates/caph-sys/src/ktls.rs`; per port `PortTls` stores, per port session ticketers, and live on disk rotation via supervised `watch_tls_files` in `crates/caph-proxy/src/runtime.rs` |
| Automatic certificates (ACME) | `crates/caph-acme/src/`: `manager.rs` (the task: jobs, CA I/O), `state.rs` (units, readiness, what each name is served), `units.rs` (bases, wildcard and exact units, the dormant rule), `schedule.rs` (when to renew, check, retry per unit), `ari.rs` (renewal information, RFC 9773), `protocol.rs` (RFC 8555 flow) with `protocol/authz.rs` (HTTP-01 and DNS-01 authorizations), `challenge.rs` (published HTTP-01 tokens and DNS-01 TXT values), `dns01.rs` (readiness probe, `diagnose` and its links), `caa.rs` (RFC 8659/8657 verdicts), `storage.rs`; HTTP-01 answer in `caph-proxy/src/server.rs`; end-to-end tests `caph-proxy/tests/acme_pebble.rs` (issuance, ARI windows, a past window renewing with `replaces`) and `acme_dns01.rs` (a wildcard over DNS-01 through the delegated zone) |
| Delegated ACME DNS (`acme_dns`) and setup lookups | directive in `crates/caph-config/src/acme.rs`; the listener in `crates/caph-proxy/src/dns.rs`; `caph check`'s DNS section in `crates/caph/src/dnscheck.rs`; `crates/caph-dns/src/`: `wire.rs` (bounded DNS format), `answer.rs` (authoritative zone), `rrl.rs` (per-prefix rate limit), `server.rs` (UDP/TCP transports), `resolve.rs` (stub resolver), `testing.rs` (a scripted recursive resolver for tests, feature `testing`); `tests/dig.rs` and `tests/unbound.rs` |
| Response compression (`encode`) | `crates/caph-proxy/src/encode.rs` (negotiation, headers, `Stream`); encoders in `caph-codec/src/`: `deflate.rs` + `gzip.rs`/`zlib.rs`, `zstd/`, `brotli/`, sharing the LZ77 matcher in `lz.rs`. New IANA codings fail `tools/rfcs.py --check` until decided in its `CODINGS` |
| Static files | `crates/caph-files/src/` (`resolve.rs` including default dotfile blocking except top level `/.well-known/`, ready packed `.zst`/`.br`/`.gz` sidecars skipping `ELOOP`/`ENXIO`/empty/older sidecars, and `FileIdentity` on `dev`, `ino`, `len`, `mtime`, `ctime`; `conditional.rs` with 128 bit `FileIdentity` validators `Validators::from_identity`, `Validators::for_identity_encoded`, `Validators::for_sidecar_identity`, and `evaluate_representation`; `mime.rs`), served by `caph-proxy/src/files/` (`mod.rs`, `cache.rs`, `resolve.rs`, `send.rs`, `tests.rs`) with a bounded per thread `Arc<Mutex<FileCache>>` (lazy per thread clear on next lookup after reload, 1 second freshness check, bounded 250 ms revalidation lease, 2 second stale cap, monotonic sequence tombstones, bounded 3 attempt post read `fstat` retry, and per 256 KiB HTTP/1.1 idle timeout slices), per variant `PrebuiltHeads` (HTTP/1.1 head plus stateless HPACK and stateless QPACK blocks excluding `Date` and per connection `Alt-Svc`), `files::try_fast_static_hit` shared by HTTP/1.1 (`server.rs`, `conn.rs`), inline HTTP/2 (`h2/mod.rs`), and inline HTTP/3 (`h3/conn.rs`), plus zero copy `BodySink::data_shared` and `Connection::write_shared` handoff through HTTP/2 and HTTP/3 (`caph-http/src/h2/server/`, `caph-quic/src/streams/send.rs`, `caph-proxy/src/{mux,h2/mod,h3/conn}.rs`) |
| Background tasks: supervision, heartbeats, stuck detection, systemd watchdog (tasks: upstreams, health checks, acme, dns, acme dns probe, tls file watch, alerts, admin, watchdog, accept loops) | `crates/caph-proxy/src/supervise.rs` (restart with backoff), `crates/caph-obs/src/tasks.rs` (registry, heartbeats, `inject_panic` behind `debug-panics`), `crates/caph/src/watchdog.rs` (stuck tasks, certificates at risk across all port stores, `WATCHDOG=1`), `notify.rs` (sd_notify); tests `caph-proxy/tests/supervise.rs` and the Pebble test's crashed manager |
| Fuzzing (cargo-fuzz, excluded `fuzz/` workspace) | `fuzz/fuzz_targets/`: one target per input a peer or operator controls: HTTP/1.1 requests (with differential checks between `RequestHead::parse` and `parse_request_head_borrowed`) and responses, HTTP/2 server and client, HPACK, QPACK, HTTP/3, QUIC Initial packets (sealed with real Initial keys, optionally after a real ClientHello), QUIC Retry packets and tokens (`quic_retry`), raw datagrams and frames, QUIC streams and flow control, request targets, HTTP/2 fields to HTTP/1.1 (no smuggled lines), the DNS zone, Caphfiles and Caddyfiles, JSON/base64/DER/X.509, the cache, and the encoders against reference decoders (flate2, ruzstd, brotli-decompressor; a flush must release all input so far). Shared helpers in `fuzz/src/lib.rs`; seed inputs from `fuzz/seeds.py`. A new parser gets a target |
| Tests that need an external tool | call the crate's `skip(reason)` helper (`caph-codec/src/lib.rs`, `caph-proxy/tests/common`, `caph-quic/tests/aioquic.rs`), never a bare `eprintln!("skipped…")`: `CAPH_REQUIRE_TOOLS=1` (set by `tools/gate.sh`) turns it into a failure |
| Kani bounded proofs (development only) | `verification/` is excluded from the shipping workspace and includes production source modules directly; `tools/kani.py` runs seven established proofs and retains source hashes, bounds and logs; `--explore` also attempts the larger parsers, counting timeouts as incomplete |
| Phage bounded checks (optional internal verifier) | `verification/phage/properties.rs` includes those same production modules; `python3 tools/phage.py --explore` runs seven bounded properties, a false replay control and two larger parser attempts using an external Phage verifier binary (`--binary PATH`) and Rust 1.94.1; retain each `RESULT.json`, source/LLVM hashes and unknown results under `verification/phage/results/`; it does not verify ARM, async, concurrency, FFI or the whole server |

## Debugging a failure

Failures leave evidence without anyone turning debug logging on first:

- **Flight recorders.** Every HTTP/2 and QUIC/HTTP/3 connection keeps its last 64 protocol events in a
  `caph_obs::trace::Trace` (frames, packets, key updates, losses, closes, HTTP/3 requests and resets).
  Recording is a few stores, so it is always on; the text is rendered only when a connection fails.
- **Anomaly registry.** A failure is counted under a stable signature with `caph_obs::trace::anomaly`
  and logged with the connection's trace: `Blame::Ours` (internal errors, panics, a peer closing because
  it says we broke the protocol) at error level, `Blame::Peer` (the client broke it) at info. Dumps are
  rate-limited to 3 per signature per 10 minutes; counts never are. HTTP/2 signatures carry the exact
  `file:line` of the rule that fired (`connection_error` is `#[track_caller]`).
- **Panics** go through the logger with thread, location and backtrace, and are counted.
- **Supervised tasks.** A long-lived task that panics logs `task crashed: <name> ... restarting in Ns`
  and restarts (1, 5, 30, 60 s). `status` lists every task with its state, restarts, last crash and
  seconds since its heartbeat; a task silent past its budget is marked `stuck` (anomaly, error log).
- **Watchdog.** Under systemd (`Type=notify`, `WatchdogSec=60`) Caph sends `WATCHDOG=1` only while
  no task is stuck, so a frozen or stuck process is killed and restarted. Hourly it checks the
  certificates actually served (not the ACME manager's view): less than a sixth of the lifetime or a
  day left logs `certificate at risk` and shows in `status` as `certificates_at_risk`.
- **Fault injection** (never in release): build with `--features debug-panics`, then
  `curl --unix-socket <admin.sock> -X POST http://x/debug/panic/acme` makes that task panic.

On a running server:

```sh
caph status                # "anomalies" (signature, count, blame, last_seen), "panics", "tasks", "certificates_at_risk", "alerts"
caph log-level debug       # every anomaly dumped with its trace, plus debug lines (QUIC endings with RTT, loss, bytes)
caph log-level info        # back to normal
CAPH_LOG=debug caph run   # the same from startup
```

**Alerts.** With `alert <url>` set, every `Blame::Ours` anomaly reaches the operator (once, then a
six-hourly summary), and so does an unclean exit of the previous process. A new condition that the
operator must act on and that ends by itself (an upstream down, a record chain broken) reports
`caph_obs::alert::raise` and `clear` with the same stable key. `caph alert-test` proves a target.

When you add protocol code, record the events you would want to see in a failure
(`trace.record("rx FOO stream={a} code={b:x}", a, b)`: a static string, `{a:x}` for codes in hex) and
report new failure kinds through `anomaly` with a signature that has no per-request values in it, so
counts group. A signature with `blame: ours` in `caph status` is a bug to fix: its first dumps are in
the log with the trace that led to it.

## Conventions

- One responsibility per file. Each file starts with a `//!` doc saying what it owns and which invariants it
  keeps. If a file passes about 600 lines, split it along a real boundary.
- Errors are small enums with `&'static str` context, never stringly-typed; HTTP-facing errors carry the status
  code they map to.
- Hot-path code does not allocate per request: reuse the connection's buffers and header vectors.
- An async fn's future is the union of its await points, so one large, rarely taken await sizes every
  request. Box cold awaits (dialing an upstream, the HTTP/2 upstream exchange); never box the pooled hot
  path (boxing `serve_request` cost 5%). After adding an await to the request path, measure:
  `cargo +nightly rustc -p caph-proxy --lib --release -- -Zprint-type-sizes | grep serve_request`
  (2576 bytes on 2026-09-30, after replacing the generated response's allocated field vector;
  16 bytes above the 2026-09-29 WebSocket-boxed state).
- Tests live next to the code (`#[cfg(test)] mod tests`). Protocol edge cases (smuggling, limits) get a named
  test each, so a regression names the attack it reopened.
- Keep this file and ARCHITECTURE.md current when you add a crate, module or invariant.
