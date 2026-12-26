# Caph

[![HTTP Arena H/1.1](https://img.shields.io/endpoint?url=https://http-arena.com/badge/caph/h1.json)](https://http-arena.com/#type=infrastructure&tuned=0)
[![HTTP Arena H/2](https://img.shields.io/endpoint?url=https://http-arena.com/badge/caph/h2.json)](https://http-arena.com/board/http2/#type=infrastructure&tuned=0)
[![HTTP Arena H/3](https://img.shields.io/endpoint?url=https://http-arena.com/badge/caph/h3.json)](https://http-arena.com/board/http3/#type=infrastructure&tuned=0)

**Caph makes it fly securely, so you can enjoy your flight.**

Caph is a reverse proxy, load balancer, static file server, and automatic HTTPS server for Linux, written in Rust by Nexaaly ([caphserver.com](https://caphserver.com)).

Write a three line config file. Get HTTP/1.1, HTTP/2, and HTTP/3 with automatic TLS certificates, `401 / 401` protocol compliance, and `25 / 25` survival under adversarial load tests on [HttpArena](https://http-arena.com/).

Every protocol inside Caph is our own Rust code on `std`: HTTP/1.1, HTTP/2, HPACK, QUIC, HTTP/3, QPACK, ACME, DNS, caching, and gzip/zstd/Brotli compression. Only **three pinned runtime crates** ship in the binary: `tokio`, `rustls`, and `aws-lc-rs`.

---

## Start in 30 seconds

### 1. Try it right now (no config file)

Forward port `8080` to a local app on port `9000`:

```sh
caph reverseProxy --listen 8080 --to localhost:9000
```

Open `http://localhost:8080`. Send traffic across two apps by passing `--to` twice:

```sh
caph reverseProxy --listen 8080 --to localhost:9000 --to localhost:9001
```

### 2. Put a domain online with automatic HTTPS

Create a file named `Caphfile`:

```caphfile
example.com {
    reverseProxy localhost:9000
}
```

Check the config and start Caph:

```sh
caph check --config ./Caphfile
sudo caph run --config ./Caphfile
```

Point your domain DNS at the server. Open TCP ports `80` and `443`, plus UDP port `443` for HTTP/3. Caph fetches and renews your Let's Encrypt certificate on its own, redirects HTTP to HTTPS, and serves HTTP/1.1, HTTP/2, and HTTP/3 automatically.

*(Upgrading from a previous config? Caph checks `./Caphfile` first and falls back to `./Gatefile`, then `/etc/caph/Caphfile` and `/etc/caph/Gatefile`.)*

---

## Independent benchmarks and verification

### HttpArena 64 core infrastructure league

Measured independently on a 64 core AMD Threadripper PRO 3995WX (Linux 6.17) in the [HttpArena infrastructure league](https://http-arena.com/#type=infrastructure&tuned=0) (entry `caph`, Rust, zero external crates beyond the three pinned runtime crates):

| Protocol family | Rank (default) | Composite score | Rank (with memory bonus) | Key throughput and memory |
| --- | --- | ---: | --- | --- |
| **HTTP/1.1** | **#1 of 11 (Gold)** | **4000.0 / 4000** | **#1 of 11 (Gold)** | `4.04M` req/s `baseline` (`141 MiB`), `2.80M` `limited-conn` (`150 MiB`), `1.91M` `json-tls` (`179 MiB`), `1.25M` `static-tls` (`161 MiB`) |
| **HTTP/2** | **#2 of 10 (Silver)** | **1867.2 / 2000** | **#1 of 10 (Gold)** | `15.55M` / `15.37M` req/s `baseline-h2` (`90` / `124 MiB`), `1.59M` / `1.57M` `static-h2` (`198` / `409 MiB`) |
| **HTTP/3** | **#1 of 8 (Gold)** | **1833.5 / 2000** | **#1 of 8 (Gold)** | `8.33M` req/s `baseline-h3` (`93 MiB`), `1.11M` `static-h3` (`336 MiB`) |

* **100% protocol compliance (`401 / 401`, 0 failed):** `http11probe` `170 / 170`, `h2spec` `146 / 146`, and `h3spec` `85 / 85`, plus `tls_check` passing live certificate rotation, SNI, session resumption, and clean `close_notify`.
* **100% adversarial resilience (`25 / 25` survived):** `0%` liveness drop and `0s` recovery inside a 4 GiB / 2 CPU container across all 25 applicable attacks, including Slowloris (`slow-headers`), R.U.D.Y. (`slow-body`), `slow-read`, `pipelining-flood`, `tls-handshake-flood`, `dheat`, `abort-storm`, `fd-exhaustion`, `header-bomb`, `redos-headers`, and `range-bomb`.

### 4 core reverse proxy comparison

Benchmarked locally on the same 4 dedicated CPU cores, same origin, and same TLS stack with every proxy returning only `2xx` responses. Full methodology and hardware notes live in [bench/README.md](bench/README.md).

| Metric (4 cores, open loop) | Caph | nginx | HAProxy | Pingora | rpxy | Caddy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **HTTPS keep alive (req/s)** | **126k to 128k** | 90k to 92k | 103k | 53k | 41k | 28k |
| **HTTP/2 (req/s)** | **211k to 219k** | 155k to 159k | 142k | 85k | 104k | 23k |
| **New TLS handshakes/s** | **15.1k to 15.2k** | 7.5k to 7.8k | 7.4k | 12.5k | 14.5k | 7.1k |
| **100 MiB file transfer (MiB/s)** | **15.8k to 16.8k** | 2.1k to 2.3k | 14.3k | 4.0k | 4.6k | 3.9k |
| **Idle process memory** | **4.2 to 5.7 MiB** | 33 MiB | 49 MiB | 11 MiB | 31 MiB | 52 MiB |
| **Memory per idle TLS socket** | **15.2 KiB** | 32.2 KiB | 32.0 KiB | 51.5 KiB | 16.1 KiB | 18.7 KiB |
| **Peak memory (HTTPS keep alive)** | **32 to 39 MiB** | 55 MiB | 73 MiB | 132 MiB | 144 MiB | 104 MiB |

**Honest trade offs:** Caph runs on Linux only. Plain idle HTTP/1.1 sockets take 6.5 to 6.9 KiB (compared to 3.9 KiB in nginx), and there is no third party plugin marketplace (extensions compile in cleanly via `caph::main_with_modules`). In return, you get one audited binary on three pinned runtime crates with fast HTTP/1.1, HTTP/2, and HTTP/3, low memory use, built in slow attack defense, and automatic certificates.

---

## Showcase: practical `Caphfile` examples

Routes inside a site run **in the exact order you write them**. The first matching line handles the request, so you never have to guess hidden directive priority rules.

### Load balancing with health checks and failover

Send traffic to whichever app has the fewest active requests, probe `/health`, and take unhealthy servers out of rotation on their own:

```caphfile
example.com {
    reverseProxy 10.0.0.10:9000, 10.0.0.11:9000, 10.0.0.12:9000 {
        loadBalance leastBusy
        healthCheck /health {
            interval 5s
            timeout 2s
            fails 3
            passes 2
        }
    }
}
```

Supported load balancing policies: `roundRobin`, `leastBusy`, `weighted`, `adaptive` (peak EWMA latency), `ipHash`, `uriHash`, `byHeader`, and `random`. Every upstream also has a passive circuit breaker and automatic retry when connecting fails.

### Local Unix domain socket upstreams and per visitor rate limits

Talk to local apps over Unix sockets without opening loopback TCP ports, and protect sensitive routes with per client rate limits:

```caphfile
app.example.com {
    rateLimit /api/login 5/m
    rateLimit /api/* 60/m
    rateLimit 300/m

    reverseProxy /api/* unix:/run/app.sock
    reverseProxy /grpc/* h2c+unix:/run/grpc.sock
}
```

Every `rateLimit` rule runs on the canonical request path so percent encoding and dot segments cannot slip past a tighter rule.

### Full website: static files, API proxy, compression, caching, and headers

Serve your frontend files, proxy `/api/*` to a backend with an in memory RFC 9111 cache, compress responses with zstd, Brotli, and gzip, and add security headers:

```caphfile
example.com {
    compress zstd br gzip
    cache 64MiB

    responseHeader {
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
        Referrer-Policy strict-origin-when-cross-origin
    }

    reverseProxy /api/* localhost:8080
    reply /health "{\"ok\":true}"
    serveFiles /srv/website {
        try {path} {path}.html {path}/index.html
    }
}

www.example.com {
    redirect https://example.com{uri} permanent
}
```

`serveFiles` serves ready packed `.zst`, `.br`, and `.gz` sidecar files when accepted by the client, keeps a bounded per worker file cache that revalidates on disk every second, supports `ETag`, `If-None-Match`, and byte ranges, and blocks symlink escapes above the site root.

### gRPC and HTTP/2 upstreams

Multiplex requests over pooled HTTP/2 connections to gRPC or HTTP/2 backends:

```caphfile
grpc.example.com {
    reverseProxy h2c://127.0.0.1:50051
}
```

For TLS HTTP/2 upstreams, use `https://` with `transport http2`:

```caphfile
api.example.com {
    reverseProxy https://10.0.0.20:8443 {
        transport http2
    }
}
```

### Wildcard HTTPS with built in DNS validation (no DNS API keys on your server)

Delegate one small DNS zone (`acme.example.com`) to Caph once. Point a static `_acme-challenge` CNAME per domain at it. Caph then answers the CA's TXT challenges directly:

```caphfile
{
    email ops@example.com
    dnsValidation acme.example.com
}

example.com, *.example.com {
    compress
    reverseProxy localhost:9000
}
```

Run `caph check` and it inspects every link in your DNS and CAA chain and prints the exact DNS records to add.

### Alerts when something needs your attention

Get notified on `ntfy.sh`, Slack, Discord, or any HTTPS JSON webhook when something breaks. Caph alerts on down upstreams, expiring certificates, crashed tasks, and unexpected exits:

```caphfile
{
    email ops@example.com
    alert https://ntfy.sh/my-secret-caph-topic
}

example.com {
    reverseProxy localhost:9000 {
        healthCheck /health
    }
}
```

Test delivery right away with `caph alert-test`.

### Move from Caddy in one command

Translate an existing `Caddyfile` to a `Caphfile` and validate the result:

```sh
caph import-caddy Caddyfile > Caphfile
caph check --config ./Caphfile
```

Unsupported directives stop with line and column numbers instead of silently guessing; intentional differences print as notes on stderr.

---

## Everyday CLI usage

| Command | What it does |
| --- | --- |
| `caph run [--config PATH]` | Start serving the `Caphfile` (default `./Caphfile`, then `/etc/caph/Caphfile`). |
| `caph check [--config PATH] [--offline]` | Validate syntax, routes, TLS files, and advisory DNS/CAA records before touching the live server. |
| `caph reload [--config PATH]` | Validate and swap in a new `Caphfile` over the Unix admin socket with zero dropped requests. |
| `caph upgrade [--config PATH] [--binary PATH]` | Check the new binary, hand open listening sockets straight to it, and drain old connections cleanly. |
| `caph status [--config PATH]` | Print live JSON status: connections, upstreams, cache hits, certificates, renewal windows, supervised tasks, and anomalies. |
| `caph renew NAME [--config PATH]` | Trigger immediate certificate renewal for `NAME` (for example after key rotation). |
| `caph alert-test [--config PATH]` | Send a test notification to your configured `alert` target. |
| `caph log-level LEVEL [--config PATH]` | Switch live logging between `error`, `warn`, `info`, and `debug` without restarting. |
| `caph reverseProxy --listen PORT --to APP` | Quick reverse proxy from the command line with no config file. |
| `caph import-caddy CADDYFILE` | Translate a `Caddyfile` into a `Caphfile`. |
| `caph completion install` | Install built in Bash Tab completion for your user (also installed on ordinary interactive Bash commands; disable with `CAPH_COMPLETION=off`). |
| `caph version` | Print the installed binary version. |

---

## What ships inside

* **Own protocol stack:** HTTP/1.1 (`http11probe` 170/170), HTTP/2 with dynamic HPACK (`h2spec` 146/146), QUIC and HTTP/3 with QPACK (`h3spec` 85/85), and WebSockets over all three. Pooled HTTP/2 upstreams pass the gRPC interop suite.
* **Fast Linux data paths:** Thread per core `SO_REUSEPORT` workers with admission time one hop TCP balancing, a dedicated per worker plain HTTP/1.1 epoll slab reactor (`PlainH1Reactor`), ALPN gated Linux kernel TLS (`kTLS`) offload for HTTP/2 with automatic `rustls` fallback, scalar coalesced buffered TLS for HTTP/1.1, and `recvmmsg` / `sendmmsg` / `UDP_SEGMENT` GSO QUIC reactors for HTTP/3.
* **Modern TLS and automatic HTTPS:** TLS 1.3 and 1.2 on `rustls` and `aws-lc-rs`, with post quantum `X25519MLKEM768` on by default, Let's Encrypt HTTP and delegated DNS wildcards, ARI renewals (RFC 9773), and CAA checks.
* **Hardened against real attacks:** Fail closed request parsing, path canonicalization, per client `rateLimit`, per client connection caps, two stage per worker TLS admission control, minimum byte rate guards against Slowloris, R.U.D.Y., Slow Read, and Sockstress, and a private Unix socket admin API (no open TCP admin port).
* **Caching, static files, and compression:** Shared RFC 9111 response cache with collapsed misses, `stale-while-revalidate`, and `stale-if-error`, ready packed `.zst` / `.br` / `.gz` static sidecars with bounded per worker revalidating cache, built in `zstd`, `br`, `gzip`, and `deflate` encoders, plus `splice(2)` transfers.
* **Built for Linux operations:** Supervised tasks with systemd watchdog, flight recorder failure traces, zero downtime config reloads, live binary upgrades, and an in process Rust `Module` API (`caph::main_with_modules`).
* **Three runtime crates only:** Only `tokio`, `rustls`, and `aws-lc-rs` may ship in the binary. Exact versions are pinned and checked by [deps_allowlist.rs](crates/caph/tests/deps_allowlist.rs).
* **Grounded in the RFCs:** `python3 tools/rfcs.py --check` checks all 133 RFCs in [docs/rfcs.md](docs/rfcs.md) against the RFC Editor index. It fails if any spec Caph relies on is obsoleted.

---

## Build, test, and deploy

Requires Rust `1.89+` on Linux.

```sh
# Build a native release binary
cargo build --release -p caph

# Build with host filesystem paths remapped (recommended for distribution)
tools/release.sh native
tools/release.sh aarch64        # ARM64 Linux via cargo-zigbuild (glibc 2.36)

# Run formatting, lints, workspace tests, and RFC checks
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
python3 tools/rfcs.py --check

# Strict pre deploy gate (fails if optional external test tools are missing)
tools/gate.sh

# Compare Caph side by side against Caddy 2.10 (needs Docker)
python3 tools/caddy_equivalence.py --caph target/release/caph
```

Ready to run Caph as a hardened systemd service? Follow [deploy/README.md](deploy/README.md).

---

## Documentation

* [Website](https://caphserver.com): overview, guides, and quick starts
* [Getting started](docs/getting-started.md): short walkthroughs and plain explanations
* [Write your Caphfile](docs/configuration.md): practical layouts and multi site files
* [Caphfile reference](docs/caphfile.md): every directive, option, and default
* [CLI and admin interface](docs/admin.md): commands, exit codes, and status JSON schema
* [Examples](examples/): ready to copy config files (including [production.Caphfile](examples/production.Caphfile))
* [Deploying on Linux](deploy/README.md): systemd unit, live upgrades, and nftables firewall
* [Bash completion](docs/bash-completion.md): automatic and manual shell completion details
* [Architecture](ARCHITECTURE.md): how a request flows through all 13 crates
* [Benchmarks](bench/README.md): full tables and reproducible benchmark harness
* [Releases](docs/releases.md) and [Security policy](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
