# Pingora entrant

The minimal reverse proxy an operator would write with
[Pingora](https://github.com/cloudflare/pingora) 0.9.0, Cloudflare's proxy
framework, so the benchmark (`bench/bench.py`) can compare Caph with it.
It forwards every request to the origin at `127.0.0.1:9000` over plain
HTTP/1.1 with Pingora's upstream connection pool.

| listener | protocol |
| --- | --- |
| `0.0.0.0:8006` | HTTP/1.1 |
| `0.0.0.0:8446` | TLS, ALPN `h2` then `http/1.1`, certificate `/certs/bench.local.pem` + key `/certs/bench.local.key` |

## Tuning

- `pingora.yaml`: `threads: 4` (one 4-worker tokio runtime for the proxy
  service, matching the 4 pinned cores), `work_stealing: true`, no daemon,
  `upstream_keepalive_pool_size: 512`. That size is per worker thread (Pingora
  multiplies it by `threads` for its one global pool), the same meaning as
  nginx's `keepalive 512` per worker process.
- TLS is rustls on aws-lc-rs, the same rustls line and features as Caph
  (`=0.23.45`, `aws_lc_rs`, `tls12`, `prefer-post-quantum`). Pingora's rustls
  backend would install ring, but only when no provider is installed yet, so
  `main` installs aws-lc-rs first. No OpenSSL anywhere.
- HTTP/2 over TLS needs `TlsSettings::enable_h2()`; Pingora's default ALPN is
  HTTP/1.1 only.
- Logs: `logging` keeps Pingora's default no-op, so a completed request prints
  nothing. `env_logger` shows warnings and errors (`RUST_LOG` overrides), like
  the other entrants. Pingora itself logs a request the client aborted
  mid-flight at error level (for example the in-flight streams oha cuts off
  when a run ends); the `suppress_error_log` hook would silence that, and is
  deliberately left at its default.
- Built with the same release profile as Caph (`lto = "fat"`,
  `codegen-units = 1`), so neither side gets a compiler advantage. Everything
  else is Pingora's defaults.

## Build

```sh
bench/pingora/build.sh     # prints bench/pingora/target/release/pingora-bench
```

It builds in `rust:1.98.1-bookworm` (glibc 2.36, the same as the
`debian:bookworm-slim` runtime image), installing `cmake` for `libz-ng-sys`,
with `--locked` against the committed `Cargo.lock`. Crates are cached in the
Docker volume `nb-pingora-cargo`.

## Run

The binary takes Pingora's standard options; the config path is `-c`.

```sh
docker run --rm --network host --cpuset-cpus 4-7 --ulimit nofile=1048576:1048576 \
    -v "$PWD/bench/pingora/target/release/pingora-bench:/usr/local/bin/pingora-bench:ro" \
    -v "$PWD/bench/pingora/pingora.yaml:/etc/pingora.yaml:ro" \
    -v /tmp/caph-bench/certs:/certs:ro \
    debian:bookworm-slim /usr/local/bin/pingora-bench -c /etc/pingora.yaml
```
