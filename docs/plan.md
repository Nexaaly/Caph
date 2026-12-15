# Caph: design notes and roadmap

> **Note:** This document began as the original architecture and phased build plan.
> For the current shipped interface, see [docs/caphfile.md](caphfile.md),
> [docs/admin.md](admin.md), and [ARCHITECTURE.md](../ARCHITECTURE.md).

## Context

Caph is designed as a lean, high-performance reverse proxy, load balancer and automatic-HTTPS server for Linux that is:
- **as easy as Caddy**;
- **faster than nginx and rust-rpxy**;
- **a strong load balancer**;
- **renewing certificates automatically**.

Research findings that set the bar:
- **rpxy** (MIT, one maintainer) is clean, but by choice it has no retries, timeouts or passive health checks; no
  compression, header rules, static files or wildcard hosts; no metrics, admin API or graceful shutdown; and ACME only
  through TLS-ALPN-01. Its reload restarts everything.
- **Caddy** has no header read timeout (slowloris), sorts directives in a confusing order, and its admin API port
  caused CVE-2026-27589.

Core design decisions:

| Decision | Choice |
|---|---|
| Name | Caph |
| Config | Caddy-style `Caphfile` |
| v1 scope | Full Caddy replacement |
| Dependencies | **Own code, Rust std wherever possible.** The only runtime crates are **tokio, rustls and aws-lc-rs**, plus what they pull in themselves. Missing OS calls are our own `extern "C"` declarations, not libc or socket2. Dev and test tools that never ship are allowed. |

## Dependency policy, made concrete

- **tokio** `default-features=false, features=["rt-multi-thread","net","time","sync","signal"]`. There is no `macros`
  feature, so:
  - a small `race2` built on `std::future::poll_fn` replaces `select!`, with cancellation audited at each use;
  - tests use a helper that builds a runtime.
- **rustls** `default-features=false, features=["std","tls12","aws_lc_rs","prefer-post-quantum"]`, built with
  `builder_with_provider`. This drops `log`.
  - PEM comes from `rustls_pki_types::pem::PemObject`.
  - The root store is read ourselves from `$SSL_CERT_FILE`, then `/etc/ssl/certs/ca-certificates.crt`, then
    `/etc/pki/tls/certs/ca-bundle.crt`. Start is refused if it's empty.
- **aws-lc-rs:** prebuilt aarch64 bindings with the `cc` builder, so a C cross-compiler (zig cc) is required.
  `cargo zigbuild --target aarch64-unknown-linux-gnu.2.36`, falling back to a native build on ARM64 Linux.
  `target-cpu=neoverse-n1` goes only in `[target.aarch64-unknown-linux-gnu] rustflags`.
- **Allowlist test** (`tests/deps_allowlist.rs`): uses `cargo metadata` to assert that every workspace crate's direct
  normal dependencies are a subset of {tokio, rustls, aws-lc-rs}. `fuzz/` is a separate, excluded workspace.
- **Our FFI is small.**
  - Needed: `fcntl(F_SETFD)` (`FD_CLOEXEC` handover across `exec`), `epoll`, `recv(MSG_PEEK)`, `pipe2`/`splice`, `IPV6_V6ONLY`, TCP keepalive knobs, `SO_PEERCRED`, and `prctl`/`malloc_trim`.
  - Not needed: tokio `TcpSocket` already sets nodelay and reuseport; `File::try_lock` replaces flock; sd_notify is a
    std `UnixDatagram`.
- **Writing it ourselves is sized honestly:**

  | Piece | Size |
  |---|---|
  | HTTP/1.1 server and client | about 4k lines |
  | HTTP/2 with HPACK | about 8–10k lines |
  | ACME, JOSE, DER and CSR | about 4k lines |
  | DEFLATE encoder | about 1.5k lines |
  | Async TLS adapter (replaces tokio-rustls) | about 1k lines |
  | Our own QUIC/HTTP/3 | 20k+ lines, a separate project |

## Architecture

```
tokio multi-thread runtime; one listener per address, accept until WouldBlock, back off on EMFILE
 :80  → HTTP-01 answers, then a 301 to HTTPS
 :443 → caph-tls: our async rustls adapter + SNI CertStore (in memory, swapped atomically)
      → caph-http: our HTTP/1.1 (later HTTP/2) codec, streaming bodies with backpressure
      → router: site table (exact + wildcard hosts) → handlers tried in FILE ORDER, first match wins
      → handlers: proxy · files · rewrite · redirect · respond · header · encode
      → upstream registry keyed by (address, TLS params): pools, health, breakers; survives reloads
 admin.sock → check · reload · status · metrics        background: ACME scheduler, DNS refresh
```

- **Config swap:** each connection takes one `Arc<CompiledConfig>` snapshot at accept and compares a generation
  number between requests, so there are no per-request refcount bumps. A reload builds and validates off the hot
  path, then swaps. Pools, health state, breakers and certificates live in registries that are reconciled on
  reload, not rebuilt.
- **Routing:** handlers are tried top to bottom in file order, which is easier to predict than Caddy's automatic
  directive sorting.
  - **Paths are canonicalized once and fail closed.** We percent-decode once and return 400 for `%2F`, `%5C`, `%00`,
    or dot-segments that escape the root. Routing uses the normalized path, which is also what gets forwarded.
  - Path matchers are case-insensitive, like Caddy's.
- **Hot-path performance:**
  - in-place header parsing over pooled buffers, static matching for hop-by-hop headers, no allocation per request;
  - `TCP_NODELAY` everywhere;
  - upstream names resolved by a background task (std `ToSocketAddrs` in `spawn_blocking`), never per request;
  - glibc target (musl's malloc collapses under threads);
  - `lto="fat"`, `codegen-units=1`, `panic="unwind"` (isolating any panicking connection task).
- **TLS:**
  - rustls on aws-lc-rs, with X25519MLKEM768 post-quantum hybrid on by default (RFC 10024);
  - a rotating ticketer shared by all workers;
  - 0-RTT off (RFC 8470); TLS 1.3 preferred and 1.2 allowed (RFC 9325/10015/9851).
  - A 421 is returned only when the Host's certificate differs from the connection's certificate, which keeps
    HTTP/2 connection coalescing working.
- **Safe defaults:**
  - header read timeout, header and body size limits, a per-IP connection cap, a TLS handshake timeout;
  - admin API on a Unix socket only;
  - `X-Forwarded-For` **overwritten** with the client IP unless the request comes from a configured trusted proxy
    (matching today's `header_up X-Forwarded-For {remote_host}`);
  - IPv6 addresses canonicalized (`to_canonical`) in logs and headers.

## Caphfile: a multi-site production config

```
{
    email {$ACME_EMAIL}
}

example.com {
    compress gzip
    header {
        X-Content-Type-Options nosniff
        Referrer-Policy strict-origin-when-cross-origin
        Strict-Transport-Security "max-age=31536000"
        X-Frame-Options DENY
        Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
    }
    reverseProxy /api/lookup/* /api/waitlist 127.0.0.1:8081
    reply /api/* 404 "Not found"
    serveFiles /srv/site/current {
        try {path} {path}.html {path}/index.html
    }
}

www.example.com {
    header Strict-Transport-Security "max-age=31536000"
    redirect https://example.com{uri} permanent
}

app.example.com {
    rewrite /login /
    reverseProxy 127.0.0.1:8090
}

import /etc/caph/sites/*.caph     # tenant.example.com { reverseProxy 127.0.0.1:<port> }
```

- Load balancing: `proxy a:8080 b:8080 { balance least_conn  health /healthz  retry 2 }`.
- One-liner: `caph reverseProxy --listen 8080 --to 127.0.0.1:3000`.
- `caph check` gives line:column errors with "did you mean" suggestions.
- **`caph import-caddy <Caddyfile>`** translates the Caddyfile subset we use, which makes cutover a single command.

## Automatic HTTPS

- **ACME client** (RFC 8555) using aws-lc-rs.
  - JWS is ES256 with `ECDSA_P256_SHA256_FIXED_SIGNING`; the CSR uses the ASN1 signing variant.
  - The JWK thumbprint is exactly `{"crv","kty","x","y"}` in order. POST-as-GET sends an empty payload.
  - The DER reader handles UTCTime and GeneralizedTime, AKI and serial (needed for ARI).
- **Cutover scope: HTTP-01**, which needs only our CSR writer, and **Let's Encrypt profiles**. We soak on staging with
  the 6-day `shortlived` profile, so renewal gets exercised many times.
- **After cutover:**
  - **TLS-ALPN-01:** a self-signed certificate carrying a critical acmeIdentifier extension (an OCTET STRING wrapping
    another OCTET STRING), served only when the client's ALPN is exactly `acme-tls/1`.
  - **ARI (RFC 9773)** decides when to renew, with 2/3 of the lifetime as the fallback.
  - **Issuer fallback to ZeroSSL**, which needs EAB credentials, so it's enabled only when `email` or explicit EAB is
    configured.
- **Storage:** `/var/lib/caph`. Certificate and key are written as one file (write, fsync, rename, fsync the
  directory) under `File::try_lock`. New certificates swap into memory instantly.
- **Let's Encrypt limit:** 50 new certificates per registered domain per week. That caps how fast multi-tenant
  subdomains can onboard individually, so delegated DNS-01 wildcard issuance is built in.

## RFCs

`tools/rfcs.py` tracks tiers MUST/SHOULD/LATER/READ, with `--check` and `--fetch`.
Code cites RFC sections wherever a rule isn't obvious, and tests use the RFCs' own test vectors. Core set:

| Area | RFCs |
|---|---|
| HTTP | 9110, 9112, 9113, 7541 (HPACK) |
| Streaming | 10036 (incremental forwarding) |
| HTTP/1.1 upgrade hazards | 9931 |
| Methods | 10008 (QUERY) |
| TLS | 9846 (TLS 1.3), 9325, 8996, 10015, 9851, 10024, 6066, 7301, 5280, 9525 |
| ACME | 8555, 8737, 9773, 8659/8657 |
| JOSE | 7515, 7517, 7518, 7638 |
| CSR | 2986 |
| Proxy and security headers | 7239, 9209, 8586, 6797 |
| WebSocket | 6455, 8441 |
| Compression | 1951, 1952, 7932, 8878 |
| Misc | 3986, 6265, 8305, 9651, 7838, 9460 |
| QUIC and HTTP/3 (separate project) | 9000, 9001, 9002, 9114, 9204, 9220 |

The PROXY protocol spec (HAProxy, not an RFC) is also required.

## Phases (deployable Caddy replacement first)

0. **Foundations.**
   - Workspace and `git init`; vendor and pin the three cores; allowlist test.
   - aws-lc-rs aarch64 build spike.
   - `tools/rfcs.py` with the RFC texts downloaded.
   - Bench harness: nginx, Caddy, HAProxy and rpxy in Docker, plus oha with open-loop latency correction.
1. **HTTP/1.1 proxy.**
   - Strict codec, server and client:
     - our own digit parser (std parse accepts `+5`);
     - `chunked` must be the final transfer coding; CL+TE → 400 and close; chunk-extension limits; no bare LF;
     - always re-serialize framing instead of forwarding the client's bytes;
     - strip headers named in `Connection` before adding XFF;
     - drop `Upgrade: h2c`; answer CONNECT with 405;
     - responses without length framing are read to close and never pooled;
     - 1xx responses (including 103) are forwarded; trailers and 100-continue are supported.
   - Upstream pool: liveness checked with `poll_peek` on checkout; idle timeout below the upstream's keep-alive; one
     retry only when zero bytes were exchanged and the method is idempotent (this avoids stale-pool 502s).
   - Caphfile parser and compiler, fail-closed router, balancers (round_robin, random, first, least_conn), timeouts,
     WebSocket over HTTP/1.1, streaming that is safe for SSE.
   - Reload through admin and SIGHUP; graceful drain; CLI.
   - **Gate: plaintext benchmark vs nginx and rpxy.**
2. **TLS.** Async rustls adapter:
   - read_tls/process/write_tls loop; flush `wants_write` before reading;
   - close_notify on shutdown; EOF without close_notify on an unframed body is treated as truncation;
   - handshake timeout.
   - Tests use 1-byte reads and writes, full 16 KiB records, and simultaneous shutdown from both sides.
   - Also: SNI CertStore, manual certificate files, the 301 redirect, the shared ticketer, and the 421 rule.
3. **ACME with HTTP-01.** Root store, CSR, profiles, storage and locks, backoff, instant certificate swap.
   **Gate: Pebble + pebble-challtestsrv tests, then a Let's Encrypt staging certificate.**
4. **Caddy parity.**
   - `files` with try, index, ETag/Range/conditional requests, precompressed `.zst/.br/.gz`, and MIME types.
   - Our own gzip encoder for `encode`; `header`, `rewrite`, `redirect` (`{uri}`) and `respond`; import globs, env
     vars and snippets; `import-caddy`.
   - **Gate: a URL corpus returns the same status, headers and decoded bodies from Caddy and Caph.**
5. **Production deployment.**
   - Soak on staging with the shortlived profile.
   - Run Caph on an alternate port next to an existing proxy, then switch.
   - Deliver a systemd unit: `Type=notify`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`,
     `ProtectSystem=strict`, `StateDirectory=caph`, `LimitNOFILE`.
   - Logs go to journald through a bounded queue on a writer thread.
6. **HTTP/2.**
   - Our own h2 server and client with HPACK.
   - Connection-level window credit returned on receive, stream-level credit on forward; larger initial windows.
   - Limits on client resets and server-issued resets (MadeYouReset, CVE-2025-8671).
   - CONTINUATION capped before HPACK decoding, header list capped after.
   - Reject CR, LF and NUL, and connection-specific headers; check that DATA frames add up to content-length.
   - Upstream multiplexing; two-step GOAWAY drain.
   - `ENABLE_CONNECT_PROTOCOL` is on since 2026-09-29: WebSockets over HTTP/2 (RFC 8441) and HTTP/3
     (RFC 9220) are bridged to HTTP/1.1 upgrade upstreams.
   - **Gate: h2spec 100% and hpack-test-case vectors.**
7. **Certificates, part 2.** TLS-ALPN-01, ARI, ZeroSSL fallback, and DNS-01 wildcard (RFC 2136, then the DNS
   provider's API).
8. **Resilience and operations.**
   - Done 2026-09-29: active health checks (`health /path`, `checks.rs`), keyed by (address, probe
     settings), not the address alone (rpxy #678): two routes probing one upstream with different paths or
     intervals do not overwrite each other's verdict. The passive circuit breaker (`health.rs`) opens on 3
     connect failures or 5 gateway failures (502/503/504, response timeouts) in a row, half-opens after its
     window, and stays keyed by address, since those failures mean the same for every route.
   - Done: Stateless QUIC Retry (RFC 9000 sections 8.1.2 to 8.1.4 and 17.2.5; RFC 9001 section 5.8) under
     load: `caph-quic/src/retry/` builds RFC 9001 Retry Integrity Tags (verified against Appendix A.4),
     seals rotating ephemeral AES-256-GCM tokens bound to canonical client IP, UDP source port, ODCID, Retry
     SCID, and monotonic timestamp with a fixed capacity O(1) anti replay filter, and rejects bad or replayed
     tokens statelessly with `INVALID_TOKEN` (`0x0b`). `caph-proxy/src/h3/mod.rs` tracks unvalidated
     handshakes and switches to stateless Retry automatically under handshake spikes or admission pressure so
     spoofed Initial floods cannot exhaust `max_connections`.
   - Balancers: p2c-EWMA, weighted, ip/uri hash (done 2026-09-29); AES-GCM sticky cookie.
   - Done 2026-09-29: HTTP/2 to upstreams for gRPC (`h2c://`, `transport http2`): the sans-IO client in
     `caph-http/src/h2/client/`, pooled multiplexed connections and full-duplex streams in
     `caph-proxy/src/h2up/`, verified with gRPC's interop suite. Later: gRPC health checks
     (grpc.health.v1), cleartext h2c from clients on plain ports, WebSockets over HTTP/2 (RFC 8441).
   - Done 2026-09-29: `cache` (RFC 9111, 5861, 9211) in front of HTTP/1.1 and HTTP/2 upstreams, with
     background stale-while-revalidate: `caph-cache` plus `caph-proxy/src/cache/`. Later: storing one
     encoded copy per coding instead of compressing each hit, and a purge command.
   - Done 2026-09-29: zero-downtime binary upgrade (`caph upgrade`, sockets inherited over exec).
     Later: systemd socket activation.
   - Prometheus metrics labelled by site (never by raw Host).
   - PROXY protocol.
9. **Performance pass.** Profiling, buffer pools, header tries, and kTLS + sendfile for static files over TLS (kernel
   ≥6.14). **Gate: published benchmark report.**
10. **Separate project: our own QUIC + HTTP/3** on `rustls::quic`, with GSO/GRO through FFI.

## Verification

- **Every phase:** `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, the allowlist test, and
  `tools/rfcs.py --check`.
- **Conformance:**
  - http-garden differential tests and PortSwigger smuggling cases against our HTTP/1.1;
  - h2spec and hpack-test-case;
  - Autobahn WebSocket suite run through the proxy;
  - an SSE stream held open across a reload;
  - testssl.sh for the TLS configuration;
  - Pebble for ACME;
  - the Caddy URL-corpus equivalence test.
- **Fuzzing:** a separate `fuzz/` workspace (dev-only) covering the HTTP/1.1 parser, h2 frames, HPACK, Caphfile, JSON
  and DER.
- **Benchmarks:**
  - Open-loop, fixed rate at 25/50/75/90% of max, reporting p50/p99/p99.9, errors, CPU per request and RSS. h2load is
    closed-loop, so it's never used for p99.
  - Every proxy runs with the same key exchange and ciphers.
  - Scenarios: plaintext keep-alive, new TLS handshakes per second, TLS keep-alive, a small static file, a 100 MB file,
    WebSocket.
  - Locally the load generator runs pinned to separate cores. On remote hosts it runs from a second machine, with steal time
    recorded and A/B runs interleaved.
  - **Target: beat nginx and rpxy on p99 at equal load, and match or beat their throughput.**
