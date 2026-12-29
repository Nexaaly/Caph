# Caph architecture

How a request moves through the code, which crate owns what, and the invariants that keep it safe.
Status markers: **built** exists and is tested; **phase N** is planned in `docs/plan.md`.

## Crates

Dependencies point downward only; `caph-codec` and `caph-sys` depend on nothing.

```
caph            binary: CLI, runtime, signals, admin socket, alert delivery         built
 ├─ caph-proxy      accept loop, router, forwarding, upstream pools, load balancing      built (HTTP/1.1, /2, /3)
 │   ├─ caph-http   HTTP/1.1, HTTP/2, HTTP/3 (sans-IO), HPACK, QPACK, async I/O, paths   built
 │   ├─ caph-quic   QUIC transport (RFC 9000/9001/9002), sans-IO, on rustls::quic        built
 │   ├─ caph-config Caphfile lexer, parser, compiler into immutable route tables         built
 │   └─ caph-obs    logger, access log, anomalies, tasks, alert queue                   built
 ├─ caph-tls        async rustls adapter, Linux kTLS offload, SNI cert store, self signed certs built
 ├─ caph-acme       ACME client, JWS, CSR, storage, renewal scheduler, DNS-01 planning    built (HTTP-01, DNS-01, ARI)
 ├─ caph-dns        delegated ACME authoritative zone and bounded stub resolver         built
 ├─ caph-files      static files: try_files, index, conditional and range requests        built
 ├─ caph-codec      JSON, dates, base64, DER, DEFLATE/gzip/zlib, zstd, Brotli             built
 └─ caph-sys        our own FFI for the few OS calls std lacks                           built (IPV6_V6ONLY, UDP bind, RLIMIT_NOFILE, TCP_USER_TIMEOUT, TCP_NOTSENT_LOWAT, SO_LINGER, epoll, eventfd, send, kTLS)
```

`caph-cache` is a separate workspace crate depending on `caph-http` and
`caph-codec`; `caph-proxy/src/cache/` serves from it.

## CLI and shell setup

`caph/src/lib.rs` owns process/runtime setup and serving commands (invoked by the thin `caph/src/main.rs` binary entrypoint);
`commands.rs` owns one shot config checks, admin requests and completion
commands. `completion/` embeds the Bash script in the binary and installs
it in the invoking user's data directory. It adds one managed loader block
to `.bashrc` and the selected existing Bash login profile, preserving existing
text and in home symlinks. A login profile is created only when none exists. The effective
UID comes from the small Linux FFI in `caph-sys/src/identity.rs`. Setup refuses
files owned or writable by another user and custom completion scripts.
Ordinary commands in a non root Bash terminal attempt setup before dispatch;
serving, help/version, translation and redirected output skip it. Completion
setup never runs on a request path or in a service background task.

## Delegated `DNS-01`

`acme_dns <zone>` validates certificates over `DNS-01` (RFC 8555 section 8.4) through a zone delegated to this
server, so wildcards need no DNS provider API and no secrets on the server:

- **Answering** (`caph-proxy/src/dns.rs`, supervised as `dns`): UDP and TCP on the configured port, bound
  without `SO_REUSEPORT` and retried every 5 s while busy (which also covers `caph upgrade`, whose
  handover carries only the HTTP sockets). Each query takes a snapshot: the zone from `acme_dns` and the TXT
  values `caph-acme/src/challenge.rs` holds for `<base>.<zone>`. `caph-dns` does the wire work: the parser
  rejects malformed names, pointers and records before policy runs; the answerer keeps AA on in zone negative
  replies, answers empty non terminals with NODATA from the published owner list, returns a one second SOA
  with negative answers and never recurses; a per prefix token bucket drops floods.
- **Planning** (`caph-acme/src/units.rs`, pure): each name's base, a wildcard unit `[b, *.b]` per base, an
  exact unit per exact name, and the dormant rule. `state.rs` holds units, readiness and certificates, picks
  the next job and the method per unit, and serves each name the longest lasting certificate covering it.
- **Readiness** (`caph-acme/src/dns01.rs`, supervised as `acme dns probe`): per base, publish a random value
  and resolve `_acme-challenge.<base>` the way the CA will; any value from the last 24 hours proves the
  chain. When it fails, `diagnose` names the first broken link (the signpost CNAME, the NS delegation, a DS
  record, the name server answering). Timeouts are inconclusive and keep the previous verdict.
- **Ordering** (`protocol/authz.rs`): every TXT value of an order is published before any challenge is
  triggered, since `b` and `*.b` share one owner name; a DNS failure of a `dns-01` order marks the base not
  ready.
- **Guidance**: `caph check` (`caph/src/dnscheck.rs`) checks the same links, plus CAA
  (`caph-acme/src/caa.rs`, RFC 8659 and 8657), and prints the records to add; `status` shows `acme.dns`.
- **Tests**: `caph-dns/tests/{dig,unbound}.rs` for interop; `caph-proxy/tests/acme_dns01.rs` runs Pebble
  against a scripted recursive resolver (`caph-dns/src/testing.rs`, feature `testing`) that forwards the
  zone to our own listener.

## Shared response cache

`caph-cache` accepts the proxy's canonical scheme, authority and target URI,
request fields, response metadata, and an injected clock. It stores only complete
GET or HEAD responses. A HEAD only entry cannot answer GET. Range and 206 are
bypassed. The shared cache policy rejects `private`, `no-store`, `Set-Cookie`,
and unauthorised storage of responses to `Authorization` requests. Stricter than
RFC 9111, a request carrying `Cookie` shares only responses the origin marked
`public` or `s-maxage` (stored or served): a personalised page whose origin
forgot `private` never reaches another user. `Vary`
matches nominated request fields conservatively: field names are case insensitive,
outer OWS is trimmed, duplicate lines are joined in order, and arbitrary field
values are not case folded or reordered. `Vary: *` is not stored. `caph-proxy/src/cache/`
feeds effective regenerated forwarding headers (`X-Forwarded-For`,
`X-Forwarded-Proto`, `X-Forwarded-Host`) into `Vary` evaluation so responses
varying on client identity never leak across visitors, `caph-cache/src/key.rs`
canonicalizes authority to prevent port or trailing dot cache fragmentation,
and `entry.rs` applies the protected end to end header list when filtering
`Connection:` tokens along with strict ASCII digit parsing for `Age`.

The store is sharded by the primary URI key. Each shard has a fixed slice of the
total byte budget and a CLOCK ring (second chance, O(1) per hit; a hit only sets a
reference bit) for complete immutable entries; the per entry limit
also bounds a streaming fill. A dropped, rejected or invalidated fill wakes its
waiters, which can fetch independently. Unsafe successful responses cancel
in flight fills as well as evicting existing entries, so an old fill cannot
resurrect invalidated data. No background task is started by this crate.

In the proxy (`caph-proxy/src/cache/`), a site's `cache` wraps its proxy
routes; the whole cached flow is one boxed future, so routes without a cache
keep their request future size. The request's method and fields are copied
once into a pooled buffer (the cache keeps reading them while the exchange
writes to the client). A hit is sent by `cache::serve` through the same
header rules, `Via`, `encode` and framing as a relayed response; a miss or a
revalidation runs `forward::exchange` (or `h2up::exchange` for an HTTP/2
upstream, at the same points) with `Hooks`. At the response head the
hooks invalidate after an unsafe method, update GET entries after a HEAD,
refresh a stale entry on 304 (served instead of the 304), serve stale on a 5xx
with `stale-if-error`, or begin the fill; the body then flows through `Tee`,
which copies each chunk into the fill, and only a body that ended cleanly is
stored (a stored body is never spliced). An upstream that fails before
answering falls back to a stale entry the same way (`fail_or_stale`).
Revalidation sends the stored validators instead of the client's, whose own
conditionals are then answered from the refreshed entry. Invariants: a
WebSocket upgrade never reaches the cache; nothing is sent to the client
before the head decision, so a stored answer can still replace the
upstream's. Within `stale-while-revalidate` the stale entry answers at once and
`cache/background.rs` spawns the refresh under a global concurrency cap
(`MAX_REFRESHES`): the same exchange and hooks, with a client (`Discard`) that
keeps nothing. It transfers the `Fill` slot continuously into the spawned task
(`Fill::into_owned`) so one refresh runs however many requests arrive, reaches
its route through a `Weak<Runtime>` (`Arc::new_cyclic`), and races the exchange
against reload and shutdown watches so an old generation is cancelled instead
of poisoning a reused cache. Both foreground and background `Hooks` serialize
positive cache mutations (`observe_head`, `refresh_304`, `fill.begin`,
`writer.finish`) with `Shared::reload` via a generation guard while still
allowing in flight unsafe methods to invalidate retained cache entries (RFC 9111
section 4.4).

A fresh hit allocates nothing (`tests/alloc.rs` counts): the lookup borrows the
request's key (`key.rs`, `Borrow<dyn KeyLike>`, scheme and authority folded while
hashing), matches `Vary` and parses `Cache-Control` in place, and `Served::fields`
walks the stored field block (`fields.rs`: all names and values in one allocation)
straight into the caller's sink, adding `Age` and its own `Cache-Status` member
formatted on the stack. The member is a field line of its own after any stored
`Cache-Status`, which RFC 9110 section 5.3 makes the same as appending to that
list. Shards are chosen with a randomly keyed hash, so no client can aim its keys
at one shard.

## Life of a request (HTTP/1.1)

1. `caph-proxy/src/server.rs` accepts a TCP connection and admits it against `max_connections` and the
   client's `max_connections_per_ip` share (`admission.rs`; over a cap it is closed unread). It sets
   `TCP_NODELAY` and `TCP_USER_TIMEOUT` (`30s`, `caph-sys/src/socket.rs`, also inherited from listeners)
   and takes a snapshot of the
   current `Arc<Runtime>` (config plus resolved upstream handles, `runtime.rs`) for this connection.
   On a TLS port, `caph-tls/src/config.rs` orders server cipher suites with `ignore_client_order` so TCP
   and QUIC listeners prefer `TLS_AES_128_GCM_SHA256` ahead of 256 bit and ChaCha20 suites, and enables
   secret extraction only on listeners advertising `h2` with kernel kTLS available.
   `handshake_then_serve` runs the admitted handshake through `caph_tls::accept_tcp_with_prefix`
   (`caph-tls/src/ktls.rs`) under the header read timeout, returning a unified `ServerTcpTls`;
   `caph-tls/src/store.rs` picks the certificate from the SNI (exact, then single label wildcard) and
   refuses unknown names. On Linux, `caph-sys/src/ktls.rs` probes kernel kTLS support once at startup
   (`probe_ktls_support`), and kTLS offload is opt in via `CAPH_KTLS=1` and strictly ALPN gated to `h2`
   (both via a bounded pre scan of the `ClientHello` ALPN list and a mandatory post handshake
   `alpn_protocol() == Some(b"h2")` guard before installing `TCP_ULP` `"tls"` plus `TLS_TX` and `TLS_RX`
   keys onto `KtlsStream`). By default, HTTP/2 TLS connections stay in userspace `rustls` and enroll into
   `H2Reactor` as buffered `RawRustlsStream` with `GatherSlab` (`caph-tls/src/raw_rustls.rs`), avoiding
   kernel kTLS TX overhead while retaining `KtlsStream` opt in support. `KtlsStream`
   reads directly into spare buffer capacity without `memset` (`recv_tls_record_spare`) and handles
   `close_notify`, alerts, and TLS 1.3 `KeyUpdate` rotation in safe Rust with zero `unsafe` code outside
   `caph-sys`. HTTP/1.1 TLS connections unwrap straight to buffered `ServerTls<TcpStream>`
   (`caph-tls/src/stream.rs`) with a 96 KiB buffer limit on that unwrapped path (defensive non buffered
   fallback variants keep their default limit) and thread local scalar record coalescing (allocated once
   per worker thread, avoiding per call heap allocations after warmup). When kernel TX rekey is
   unavailable for the negotiated cipher on an HTTP/2 kTLS stream, `KtlsStream::near_rekey_limit` triggers
   65,536 records before the confidentiality cap so HTTP/2 starts a graceful two step `GOAWAY` drain
   (while defensive HTTP/1.1 `Connection: close` and WebSocket 503 guards remain in place if kTLS were
   ever enabled on HTTP/1.1), and any single long streaming body still terminates fail closed at the hard
   record limit.
   Whenever the kernel lacks kTLS,
   the handshake negotiates TLS 1.2 or an unsupported cipher, or kernel offload declines, `ServerTcpTls`
   falls back automatically to userspace `rustls` (`UnbufferedServerTls` in `caph-tls/src/ktls.rs` or
   `ServerTls` in `caph-tls/src/stream.rs`). Everything below then reads and writes through the TLS stream.
   On a plain port, a `GET /.well-known/acme-challenge/<token>` for a token we published is answered from
   `caph-acme/src/challenge.rs` before host routing, so HTTPS redirects never swallow a validation.
2. Plain HTTP/1.1 keep alive connections run complete buffered requests through the transactional
   synchronous turn engine (`caph-proxy/src/h1_turn.rs`), which parses directly from the worker
   receive scratch via `parse_request_head_borrowed`, caches per connection host routing in
   `FastHostCache` and RFC 9110 `Date` lines in `BatchDateCache`, and writes inline responses
   through `caph_sys::send_nonblocking`. After `REACTOR_PROMOTE_AFTER_REQS` completed requests,
   proven plain keep alive connections promote into each worker's `PlainH1Reactor`
   (`caph-proxy/src/h1_reactor.rs`), which drives a 128 byte `HotSlot` slab over persistent
   `EPOLLIN | EPOLLRDHUP` (`caph-sys/src/lib.rs`) with generation tagged tokens, bounded deferred
   and epoll request budgets, in loop wall time checks, and clean escalation back to Tokio on
   incomplete input, slow writes, large responses, panics, or non fast routes. Connections outside
   the sync turn read into their reusable buffer until `caph-http/src/h1/head.rs` returns a complete
   `RequestHead` (`conn.rs::read_head`). Brand new silent sockets wait at most `read_header.min(idle)`
   before their first request; the header read timeout applies from the first byte. Parse errors
   map straight to 400/408/414/431/501 responses built by `caph-proxy/src/local.rs`, and the connection
   closes. Eligible cached static `GET` or `HEAD` requests answer directly from `h1_turn.rs` or
   `server.rs::try_h1_fast_static` using `files::try_fast_static_hit`, prebuilt `PrebuiltHeads`,
   the cached `http_date_header_line`, per connection `Alt-Svc`, and `Client::send_static_head_and_body`
   before falling through to `serve_request`.
3. `caph-http/src/uri.rs` canonicalizes the path once: decode, remove dot segments, reject anything that
   escapes the root, smuggles a separator or encoded `?`/`#`, or hides a dot segment behind parameters (`..;`). Routing uses
   it without raw unencoded path parameters (as Java upstreams do, while keeping `%3B` literal); forwarding reencodes it keeping every octet the
   client encoded, except unreserved ones (RFC 3986 sections 2.2 and 6.2.2.2), so `%3B` is never turned
   into a parameter separator.
4. The router picks the site by Host (exact, then wildcard). On TLS, a Host not covered by the certificate
   negotiated during the handshake gets 421 (for both SNI and no SNI fallback connections, comparing the
   connect time leaf DER directly or checking the live SNI/fallback leaf DER together with X.509 SAN coverage
   on the connect time leaf across live rotations).
   Per visitor `rateLimit` (`ratelimit.rs`) runs right after
   `prepare_request` across HTTP/1.1, HTTP/2, and HTTP/3 (and runs again after any `rewrite` that moves
   the request onto a different rule). The router then walks the site's routes **in file order**; the first
   matching route's handler runs. Handlers: `proxy`, `files` (`caph-proxy/src/files/`, deciding with
   `caph-files`), `module` (`caph-proxy/src/module.rs`), `respond`, `rewrite`, `redirect`, `header`. `encode` is a site setting applied as each of
   those writes its response (`caph-proxy/src/encode.rs`, compressing with `caph-codec`). The walk lives in
   `serve_request` in `server.rs`.
5. `proxy`: `caph-proxy/src/acquire.rs` chooses an upstream with the configured balancer (`balance.rs`,
   skipping upstreams whose circuit breaker is open, `health.rs`, or whose active checks failed,
   `checks.rs`) and checks out a pooled connection from `upstream.rs` (a liveness probe discards dead
   ones) or dials one (TCP or Unix domain socket via `UpstreamTarget::Unix` / `UpstreamStream::Unix`,
   skipping DNS and `splice(2)` for Unix sockets), trying other upstreams on a connect failure. `caph-proxy/src/forward.rs` writes a
   freshly serialized request head (hop by hop headers stripped, `X-Forwarded-*` set, `Via` added),
   streams the body through `caph-http/src/h1/body.rs` (decode, then reencode; never pass the client's
   framing through; `pump.rs`, metering slow uploads with `RateWatch` and watching the upstream for
   early responses), reads the response head, forwards up to 8 interim 1xx responses, then streams the response body
   back. Each outcome feeds the upstream's circuit breaker: 502/503/504, a response timeout or a broken
   response counts as a gateway failure, anything else closes it.
6. The upstream connection returns to the pool only if its response framing was complete and both sides
   allow keep alive. The client connection loops to step 2, picking up a newer config generation if a reload
   happened.

## Life of a request (HTTP/2)

ALPN picks `h2` on TLS ports (`server.rs::handshake_then_serve`); there is no cleartext HTTP/2 (h2c).

1. Established HTTP/2 TLS sockets enroll conditionally from `handshake_then_serve` into each worker's
   transport independent `H2Reactor` (`caph-proxy/src/h2/reactor.rs`) up to `MAX_H2_REACTOR_SLOTS = 4096`
   live connections per worker while the reactor is available and shutdown has not started (otherwise falling
   back cleanly to Tokio `Driver`). By default, `H2Reactor` unwraps buffered userspace `rustls` via
   `ServerTcpTls::into_raw_rustls` (`caph-tls/src/raw_rustls.rs`), setting the plaintext side send buffer
   limit `set_buffer_limit(Some(H2_TLS_CIPHER_SLAB))` (`68 KiB`, keeping normal four record `64 KiB` reactor
   batches within `68 KiB` ciphertext) and `TCP_NOTSENT_LOWAT = 64 KiB` (`caph_sys::set_tcp_notsent_lowat`),
   while supporting opt in `RawKtlsStream` under `CAPH_KTLS` (`"1"`, `"true"`, `"yes"`,
   `ServerTcpTls::into_raw_ktls`) and mock transports for tests. On `RawRustlsStream::write_plaintext_vectored`,
   multi slice frames pass straight to `rustls::Writer::write_vectored` (eliminating intermediate plaintext
   staging while keeping the single slice fast path and HTTP/1.1 `write_vectored_coalesced` unchanged). Each
   worker `H2Reactor` owns ONE reusable `GatherSlab` (`68 KiB`), ONE reusable `TerminalRun` (`2048 B` scratch),
   ONE reusable `8 KiB` RX input scratch (`rx_input_scratch`), and ONE lazily allocated 16x4 associative
   `WorkerRouteMemo`, never allocated per connection, together with a generation tagged slab
   (`(gen << 32) | idx`) of lazily boxed `H2ConnSlot` entries (no `H2ConnSlot` boxes allocated while idle), a
   unified deduplicated FIFO `ready_queue` with `H2_SERVICE_BUDGET = 1` per bulk slot visit,
   `ACTIVE_POLL_WINDOW = Duration::ZERO` (zero busy spin and zero `allow_tail_hold`), conditional `EPOLLOUT`,
   a per tick `BatchClock`, a `1000 us` drive wall budget (`MAX_DRIVE_WALL_TIME`) across up to two productive
   FIFO sub rounds, and a deduplicated `FlushBatch` (cap `H2_MAX_FLUSH_SLOTS = 64`, reusing preallocated
   storage across drains and triggering an early drain immediately when inserting the sixteenth ticket at
   `H2_FLUSH_DRAIN_THRESHOLD = 16`). Two Phase `Ready Set Flush` (`RSF`) drives every tick: in Phase A, a
   readable visit attaches the worker's `TerminalRun` scratch to `conn`, loans the worker's `8 KiB`
   `rx_input_scratch` into empty `slot.core.input` (or small detached tails up to `H2_RX_TAIL_DETACH_MAX =
   1024 B` before socket reads), drains RX up to `EAGAIN` (or frame, input, `TDG`, or
   `H2_REACTOR_INTAKE_CAP = 128 KiB` caps via `Connection::recv_with_fast_path_capped`) while always
   continuing to drain unread `rustls` plaintext (`has_buffered_plaintext()`) and locally observed TLS
   `close_notify` (`peer_closed()`) so pipelined small responses group into `H1..Hn, D1..Dn` via `Terminal
   DATA Grouping` (`TDG`), then returns `rx_input_scratch` back to the worker whenever all bytes were
   consumed and capacity stayed at `8 KiB` (dropping any loaned buffer that grew to `16 KiB` or `32 KiB`
   so the worker replenishes a fresh `8 KiB` scratch on demand without retaining oversized storage, leaving
   `slot.core.input` at `0 B` capacity on cleanly consumed connections while retaining exact unconsumed
   tails strictly within `H2_INPUT_CAP = 32 KiB` whenever partial frames or paused `HEADERS` remain) and seals and detaches `TerminalRun` back to the worker before leaving the slot; pure
   inline output below `16 KiB` with no segmented `SharedDataRun`, no pending ciphertext, and non blocked TX
   credits pushes `(slot_idx, generation)` into `FlushBatch` (draining early on the sixteenth entry), whereas
   larger or segmented output flushes immediately under per slot adaptive transmit credits (`TxCreditState`:
   `Flowing` stages up to `H2_TLS_PLAINTEXT_BATCH = 64 KiB` with 16 KiB record aligned backward `IoSlice`
   trimming; on `WouldBlock` or residual `wants_write()`, the slot transitions to `Blocked` and stages `0`
   new plaintext while existing ciphertext drains first; once pending ciphertext drains cleanly, the slot
   transitions to `Recovering` and immediately resumes the full fair `H2_TLS_PLAINTEXT_BATCH = 64 KiB`
   quantum so recovered connections never suffer asymmetric tail starvation against `Flowing` peers,
   returning immediately to `Flowing` on a clean flush with zero `WouldBlock` or returning to `Blocked` if
   it stalls again)
   followed by `flush_ciphertext(&mut gather_slab)` on `RawRustlsStream`, which coalesces tiny fragmented
   bursts up to `4 KiB` in `GatherSlab` and sends multi record bulk ciphertext directly via zero copy
   nonblocking `sendmsg`, or direct single slice and vectored sends on `RawKtlsStream`. In Phase B,
   `H2Reactor` unconditionally drains EVERY entry in `FlushBatch` at the end of every sub round and tick
   (even when `MAX_DRIVE_WALL_TIME` fires in Phase A), skipping stale entries whose generation changed.
   Formal proofs for `TDG` (Proof #23), `GatherSocketSink` slab bound and wire conservation (Proof #24),
   input compaction (Proof #25), FIFO fairness plus `FlushBatch` draining (Proof #26), direct vectored
   prefix conservation (Proof #27, record `d1c8f5c4f8ba-uofk935m`), compact `OutputQueue` compaction and
   advance (Proof #28, record `8907623977ac-t2x4cy6s`), worker owned `WorkerRouteMemo` soundness (Proof #29,
   record `2f9431250935-ecn65u7j`), and RX scratch suffix conservation plus adaptive TX credit bounds
   (Proof #30, record `8f80eda89c1c-75criqwk`) are verified via `nxmath` `lean_check` (Lean 4.36.0) rather
   than inside `verification/src/proofs.rs`. Per connection receive buffers obey a strict `32 KiB` ceiling
   (`H2_INPUT_CAP = 32 KiB`) across bounded growth size classes `0`, `8 KiB`, `16 KiB`, and `32 KiB` (plus
   exact sized detached tails of `1` to `1024 B` when releasing the worker scratch), compacting
   consumed prefixes (`copy_within`) before growing and shrinking idle empty buffers back to `0`.
   Backpressure stays inside `H2Reactor` without escalation: when TCP TX hits `WouldBlock` at or above
   `H2_REACTOR_INTAKE_CAP` (`128 KiB`, aligned with bounded RX intake), the slot masks `EPOLLIN` cleanly
   (`OutOnly`) and automatically resumes `EPOLLIN | EPOLLRDHUP` with immediate local requeue once TX drains
   to or below `H2_REACTOR_INTAKE_RESUME` (`64 KiB`). Graceful shutdown final `GOAWAY` (`core.closing`)
   continues reading `WINDOW_UPDATE`, `RST_STREAM`, and `PING` frames for already admitted streams until
   completion or drain deadline expiry. Cold or stale `serveFiles` misses coalesce per worker (up to
   `MAX_INFLIGHT_FS_WAITERS = 4096` coalesced waiters across `MAX_INFLIGHT_FS_JOBS = 256` distinct keys,
   skipping route config cloning on coalesced hits and pruning dead waiters immediately on stream reset,
   close, or escalation) and run asynchronously on the fallible shared bounded FS pool
   (`files::try_submit_fs_bg`, `FS_POOL_QUEUE_CAPACITY = 4096`, initialized from the pre pinning CPU affinity
   mask and restoring that mask on `caph-fs-*` threads, returning an explicit I/O error from `run_fs_blocking`
   and rejecting background submissions if zero pool threads start), pushing completions onto a per worker queue and waking `H2Reactor` via its Linux
   `eventfd` (`caph-sys/src/lib.rs`); on wakeup the reactor checks slot generation and stream liveness and
   applies completions under one shared per drive `MAX_FS_COMPLETION_WAITERS_PER_DRIVE = 128` waiter budget
   so cold fan out interleaves smoothly with ready TX without escalating. Genuine slow paths (`reverseProxy`,
   streaming request bodies, `access_log`, conditional or range static requests, dynamic compression, blocked
   half closed EOF drain, or blocked TLS shutdown) first seal and detach `TerminalRun`, release
   `rx_input_scratch` while preserving any unconsumed `slot.input` tail, verify `epoll.del(fd)` (`Ok` or
   `ENOENT`), preserve any active EOF deadline across every escalation path, convert via `into_tokio_rustls`
   or `into_tokio_ktls`, and hand the live `H2ConnCore` (`caph-proxy/src/h2/drive.rs`) with all unconsumed
   `slot.input`, unread `rustls` plaintext, pending `OutputQueue` bytes, suspended static miss requests, and
   guards seamlessly to Tokio `Driver` (`caph-proxy/src/h2/mod.rs::serve_escalated`, which also cancels
   incomplete request bodies when `core.eof` was already observed) with zero byte loss or duplicate frames.
   All wire rules live in `caph-http/src/h2/server/` (sans IO: bytes in, events and bytes out).
   `OutputQueue::inline` starts at `4 KiB` (`INLINE_INITIAL_CAP`), clears immediately whenever draining the
   final inline descriptor leaves `inline_segments == 0` in segmented mode (and whenever a pure inline queue
   drains completely), compacts live prefix bytes ahead of any capacity growth across both pure inline
   and segmented modes (guarded by a 75% occupancy threshold to prevent thrash), and applies bounded
   hysteresis shrinking above `16 KiB` back to `8 KiB` so transient bursts reclaim memory without thrashing
   small inline traffic or active large streams. On escalated or fallback Tokio `Driver` connections,
   `h2::serve` sets `H2_TLS_BUFFER_LIMIT` (`68 KiB`) and flushes userspace TLS in `64 KiB`
   `H2_TLS_PLAINTEXT_BATCH` quanta while opt in Tokio kTLS uses `256 KiB` `H2_KTLS_PLAINTEXT_BATCH` batches,
   both without `allow_tail_hold`.
2. A complete request field section is HPACK decoded via a compile time 512 byte 8 bit `FAST_BYTE_LUT`
   plus 1 KiB binary trie fallback (`caph-http/src/hpack/huffman.rs`, preserving strict RFC 7541 section
   5.2 padding and EOS checks) and validated (RFC 9113 sections 8.2 and 8.3, `caph-http/src/fields.rs`).
   `DynamicEntry` caches immutable RFC 9113 validation metadata on insertion so single frame `HEADERS`
   requests run through a fused fast decode and validation pass (`caph-http/src/h2/server/fast.rs`) while
   keeping HPACK dynamic table lockstep identical to the slow path. Before allocating a `MuxStream` or
   spawning a task, `H2ConnCore` drives `Connection::recv_with_fast_path`: per connection inline L0
   `RouteMemo` (`0 B` heap per connection) serves single URI connections directly without hashing or L1
   allocation, while multi URI connections probe the worker owned 16x4 associative `WorkerRouteMemo` first
   (passed directly from `H2Reactor` or borrowed via thread local storage in Tokio `Driver`, enforcing exact
   `(instance, generation, port, local_port, tls, trusted, sni, authority, path)` equality with zero cross
   worker locks or atomics) and carry precomputed `hash_path`, while `CodingKeyMemo` caches the connection's
   last raw `accept-encoding` bytes per `(instance, generation, site)` so eligible cached static `GET` or
   `HEAD` hits resolve through `FastStaticQuery::try_fast_plan_inline_memo` and compact XOR folded
   `StaticPlanCache` (`2,120 B` per active connection, hoisting connection wide `encoder_id`, `table_epoch`,
   and `date_epoch` out of all 64 slots into one parent anchor and packing each 4 way set into an exact
   `128 B` two cache line SoA layout with full invalidation on any epoch change) with full epoch, lease, and
   exact byte verification without cloning `Arc<PrebuiltHeads>`. On warm front cache indexed plan hits with
   small cached static bodies up to `256 B` (`H2_INLINE_BODY_MAX = 256`, matching `TERMINAL_BODY_MAX = 256`),
   `HEADERS` and `DATA(END_STREAM)` copy directly from the front cache slice into `OutputQueue::inline` in
   one fused contiguous write (zero `Arc::clone`, zero shared output segment, single iovec, preserving TDG
   grouping); cached static bodies above `256 B` emit zero copy `OutputSegment::SharedDataRun` with one
   `Arc<[u8]>` owner and lazy 9 byte `DATA` frame header slices (zero per frame `Arc::clone`, keeping
   `OutputQueue::inline` compact at `4 KiB`). Plan misses fall back to dynamic encoding from `PrebuiltHeads`
   or stateless `FastH2Responder::send_preencoded` with `http_date_hpack_field` and per connection `Alt-Svc`,
   recording `last_fast_activity` so active connections do not idle out. Fast handled requests return inline
   inside `recv_with_fast_path` without rebuilding an HTTP/1.1 head; every miss, gated request, or non fast
   stream converts via `request::to_http1` into an HTTP/1.1 head that the strict HTTP/1.1 parser checks again
   before emitting `Event::Request` into the slow path below, so full routing and header handling share one
   code path. Frame intake bounds work per turn at `H2_TURN_FRAME_BUDGET = 128` decoded frames (without
   splitting `CONTINUATION` blocks), pauses new `HEADERS` intake proactively at `INTAKE_PAUSE_WATER` (`192
   KiB`), and pauses all frame intake at `OUTPUT_HIGH_WATER` (`256 KiB`) with half water hysteresis (`128
   KiB`), with `H2ConnCore` tracking `buffered_input_ready` to drain remaining buffered frames without
   waiting for another socket read.
3. Each request runs as its own task over `caph-proxy/src/mux.rs::MuxStream`, which implements
   `Downstream`; `serve_request` and every handler are the HTTP/1.1 ones. Request body chunks reach the task
   through a shared queue, and their flow control window returns as the handler consumes them. Response data
   goes back as commands; the task waits while more than 128 KiB of it is queued.
4. When the handler returns, dropping the stream tells the connection it is done, which frees its slot in
   `max_concurrent_streams`.

## HTTP/2 to upstreams (gRPC)

`caph-http/src/h2/client/` is the sans IO upstream HTTP/2 connection: the client preface, odd numbered
request streams, the server's SETTINGS and flow control windows, response and trailer validation, DATA
length checks, and resets and GOAWAY retryability reported as events. `caph-proxy/src/h2up/` drives it:

1. A route whose upstreams are `h2c://` or `transport http2` takes `h2up/exchange.rs` instead of the
   HTTP/1.1 flow in `forward.rs`. The request head is built by the same `headers.rs` code through a
   `RequestSink` (`RequestFields` turns `Host` into `:authority` and drops connection specific fields).
2. `h2up/mod.rs::H2Conn` is one pooled connection per worker thread (`upstream.rs::H2Slot`), usable once
   the server's SETTINGS arrived. Its protocol state sits behind a mutex shared by its driver task (socket
   I/O, dispatching events to per stream slots) and the requests on it; `open` answers at once, so a full
   connection passes the request on, and requests arriving while one connection is being dialed wait for
   it instead of dialing their own.
3. `h2up/stream.rs` is one request: an `Upload` (a `BodySink` that waits while 128 KiB are queued) and a
   `Download` (a `BodySource` returning window credit per chunk). When the client is HTTP/2 or HTTP/3,
   `Downstream::detach_body` hands the request body out as its own source and both directions run at once
   (gRPC bidirectional streaming); an HTTP/1 client's body goes first.

## Life of a request (HTTP/3)

Every TLS port also binds one `SO_REUSEPORT` UDP socket per worker runtime (`listeners.rs::bind_quic_workers`) after a preliminary plain non `SO_REUSEPORT` probe catches another process already holding the port best effort; TCP responses then carry `Alt-Svc: h3=":port"` (RFC 7838), which is how browsers find it. Failing to bind UDP only disables HTTP/3, and later reloads retry UDP provisioning automatically if a TLS port has no active QUIC group (and cancel any draining QUIC group when a removed TLS port is added back).

1. Each worker runs one supervised single task QUIC reactor (`http3 :{port} w{i}`, `caph-proxy/src/h3/reactor.rs`) on its `current_thread` Tokio runtime. The reactor drains datagrams in batches via `recvmmsg_batch` (`caph-sys/src/udp/mod.rs`) and transmits paced UDP GSO bursts (`Connection::poll_transmit_gso` plus `sendmmsg_batch` with `UDP_SEGMENT`, `h3/tx.rs`). When the kernel rejects `UDP_SEGMENT` permanently (`EIO` or `ENOPROTOOPT`), the reactor latches GSO off globally once and splits the pending GSO buffer into plain datagrams with zero packet loss; on per flow `EINVAL` or `EPERM`, only that burst splits into plain datagrams while GSO stays enabled globally, and any `EMSGSIZE` drops PMTU back to 1200 bytes on that connection alone (`Connection::on_emsgsize`). RFC 8899 DPLPMTUD probes carry an independent timeout without congestion window penalties, and consecutive 1 RTT PTOs with unacked large packets clamp PMTU back to 1200 bytes (RFC 8899 section 4.3).
2. `caph-quic/src/endpoint.rs::Router` routes packets using worker encoded local connection IDs (`CidMint::new(worker_idx, cid_key)`): each CID masks the worker index with a 16 bit SipHash 2 4 PRF over its 6 random tail bytes under a 128 bit per port key so external observers cannot correlate worker tags across rotations. Our connection IDs map to a connection from any address, while an Initial DCID maps together with the client's address. If a migrated 1 RTT packet or a retried Initial carrying a token lands on a different worker, that worker decodes the target worker index from the DCID and forwards the datagram once over a bounded peer channel without emitting a stateless reset. Unknown versions get Version Negotiation, and genuinely unknown short headers get a stateless reset derived from a port shared HMAC key. Port shared `unvalidated` and atomically reserved `active_quic_conns` counters keep `RetryPolicy::Auto` thresholds and connection caps exact across all workers. Retry token engines (`caph-quic/src/retry/mod.rs`, AES 256 GCM tokens with rotating keys and a fixed size O(1) anti replay filter) allocate lazily on first Retry with per worker scaled replay capacity. Invalid, expired, or replayed tokens receive a compact stateless Initial `CONNECTION_CLOSE` (`INVALID_TOKEN`, `0x0b`) without allocating connection state or taking an admission slot.
3. A padded Initial (direct when quiet, or carrying a validated Retry token) creates a `caph_quic::conn::Connection` and an `H3Conn` entry (`h3/conn.rs`) inside the worker reactor, eliminating per connection tasks and channel hops. A connection accepted after Retry derives Initial keys from the Retry SCID (RFC 9001 section 5.2), emits both `original_destination_connection_id` and `retry_source_connection_id` (RFC 9000 sections 7.3 and 18.2), and lifts the 3x anti amplification cap at once. New connection IDs are minted with the owning worker tag and registered in the local router before announcing packets leave, and a single reusable `Pin<Box<Sleep>>` min heap drives all connection timeouts and pacer wakes with bounded retry backoff whenever a due timer cannot transmit.
4. QUIC (`caph-quic/src/conn/`) handles the handshake through `rustls::quic`, packet protection, ACKs (including shortened ACKs under tight anti amplification budgets), loss recovery, NewReno congestion control with pacing, and flow control. HTTP/3 (`caph-http/src/h3/`) reads request stream frames, QPACK decodes field sections (`caph-http/src/qpack/`), and validates them with `fields.rs`. Before allocating a `MuxStream` or spawning a handler task, `H3Conn` drives `recv_at_with_fast_path`: eligible cached static `GET` or `HEAD` hits write prebuilt stateless QPACK `HEADERS` (`PrebuiltHeads::h3()` plus `http_date_qpack_field()`) and zero copy `DATA` directly via `Connection::write_shared` straight from `Arc<[u8]>` inside the reactor while tracking `RateWatch` progress via `Streams::send_buffered`. Every miss or gated request falls through to `Event::Request`, runs over `MuxStream` on the worker runtime, and streams cached `Arc<[u8]>` bodies through `Connection::write_shared` as stream send space opens.

## Invariants (read before touching parsing, routing or forwarding)

- **Framing is ours.** `Content-Length` plus `Transfer-Encoding`, non final `chunked`, bare CR/LF, `obs-fold`,
  whitespace before a colon and duplicate differing `Content-Length` are all rejected (RFC 9112 sections 6.3
  and 11). Upstream HTTP/1.1 responses likewise reject non chunked `Transfer-Encoding`, `Transfer-Encoding`
  combined with `Content-Length`, and HTTP/1.0 `Transfer-Encoding` with 502, and cap interim `1xx` heads at
  8 (`h1up.rs`). Relay paths omit `Content-Length` on `204 No Content` and emit canonical single decimal
  `Content-Length` on `HEAD` and `304` (RFC 9110 section 8.6, RFC 9113 section 8.1.1). Chunked decoding
  bounds chunk extension line length (`256` B), cumulative extension credit (`1024` B), and trailer count
  (`64`, `caph-http/src/h1/body.rs`). Bodies are always reframed on the way out.
- **Early upstream responses never poison the pool.** While pumping an HTTP/1.1 request body (`h1up.rs`,
  `forward.rs`), Caph watches the upstream socket for unexpected readability and rechecks `idle_and_open()`
  before returning a socket to the pool; any early response (`0.CL` or pause based desync) or dirty socket
  is closed rather than pooled (RFC 9112 section 9.6).
- **Paths fail closed.** `%2F`, `%5C`, `%3F`, `%23`, `%00`, and dot segments that climb above `/` are 400,
  never normalized silently (RFC 3986 sections 2.2 and 5.2.4). Only raw unencoded `;` strips path
  parameters for routing; percent encoded `%3B` stays literal for routing and forwarding alike.
- **Host authority is validated and consistent.** `valid_host` (`caph-http/src/h1/head.rs`) rejects multi
  dot labels, leading zero ports, and invalid IPv6 literals; HTTP/1.1 absolute URI authority must match
  `Host` (RFC 9112 section 3.2.2); mismatched ports from untrusted peers cannot poison upstream `Host` or
  `X-Forwarded-Host` or fragment cache keys (`caph-cache/src/key.rs`); and access logs record the routed
  authority.
- **Headers named by `Connection` are removed before we add our own**, and the `PROTECTED` guard list in
  `caph-http/src/h1/head.rs` and `caph-cache/src/entry.rs` prevents `Connection` from stripping end to end
  framing, authentication, cookie, CORS, WebSocket, caching, security, or forwarding identity fields
  (`Host`, `Content-Length`, `Transfer-Encoding`, `Origin`, `Authorization`, `Proxy-Authorization`,
  `Cookie`, `Set-Cookie`, `Cache-Control`, `Vary`, `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Real-IP`, `Forwarded`, `X-Forwarded-*`, and related fields). `http2-settings` is forbidden in header
  rules (`directives.rs`), and HTTP/2 and HTTP/3 responses strip `te` and trim outer OWS on rendered header
  values (RFC 9113 sections 8.2.1 and 8.2.2, RFC 9114 section 4.2).
- **`X-Forwarded-For` is overwritten** with the client address unless the peer is a configured trusted proxy,
  and from untrusted peers every other claim about the client's address or scheme (`Forwarded`,
  `X-Real-IP`, `X-Forwarded-Ssl`, ...) is dropped. Names with `_` (they shadow `-` names in CGI/WSGI) and
  `Proxy` (httpoxy) never pass; header rules cannot set framing or connection fields (`headers.rs`,
  `directives.rs` `is_protocol_field`).
- **`Upgrade: h2c` is dropped** and CONNECT gets 405: both are smuggling vectors through a reverse proxy.
- **An HTTP/2 stream holds its concurrency slot until its handler finishes**, not just until it closes on
  the wire, so resetting streams (Rapid Reset) or provoking our resets (MadeYouReset) cannot run more
  handlers than `max_concurrent_streams`; resets and control frames also drain token buckets that end the
  connection with ENHANCE_YOUR_CALM (`caph-http/src/h2/server/mod.rs`).
- **The same holds for HTTP/3**: the driver pins a request stream while its handler runs, so QUIC returns
  the stream's slot (MAX_STREAMS) only when both the transport and the handler are done
  (`caph-quic/src/streams/mod.rs` `pin`/`unpin`). A client cancel (RESET_STREAM, STOP_SENDING) stops the
  handler; one arriving before the request is read means the request never starts; every cancel spends
  from the HTTP/2 sized budget and exhaustion ends the connection with H3_EXCESSIVE_LOAD
  (`caph-http/src/h3/server.rs`, attack reproduced in `caph-proxy/tests/h3_rapid_reset.rs`).
- **A cancelled HTTP/2 or HTTP/3 request stops at once**: `forward::proxy` races the upstream exchange
  against `Downstream::cancellation`, so the upstream connection is closed (never pooled) instead of
  waiting out `response_header` for nobody. Such requests are logged with status 499.
- **HPACK blocks are encoded in wire order.** The dynamic table follows the order blocks are written, so a
  header block is encoded only when it goes into the output (trailers included), never when queued.
- **HPACK/QPACK integers are bounded in both value and octet length.** The shared
  integer reader admits at most 32 value bits and stops continuation shifts at that
  limit, including zero payloads (RFC 7541 section 5.1). Extra continuation bytes
  are decoding errors, never a shift overflow or a panic. Kani's counterexample
  and ordinary debug/release regressions cover the primitive and its callers.
- **QPACK has no dynamic table, in either direction.** We advertise capacity 0, reject any dynamic
  reference with QPACK_DECOMPRESSION_FAILED and never insert, so every field section decodes on its own:
  no blocked streams, no encoder or decoder streams of ours, no table state to desynchronize.
- **QUIC never sends more than 3x what it received from an unvalidated address** (RFC 9000 section 8.1),
  pads every datagram carrying an ack eliciting Initial to 1200 bytes, and answers unknown versions,
  stateless Retry packets, and stateless `INVALID_TOKEN` closes only to padded (>= 1200 byte) datagrams
  with strictly smaller replies, so nothing we send amplifies. A validated Retry token proves the client
  address before TLS starts and lifts the 3x cap immediately.
- **A server processes no 1 RTT packet before the handshake completes** (RFC 9001 section 5.7), and drops
  Initial keys on the first Handshake packet and Handshake keys at completion (section 4.9).
- **Retries never duplicate work.** A connect failure may move to another upstream (`retry N`), since
  nothing was sent. A dead pooled connection is retried once only when no response byte arrived and the
  request is replayable: no body, and an idempotent method or an `Idempotency-Key` header.
- **Config is immutable once compiled.** A reload builds a new `Config` and `Runtime`; pools, health state
  and certificates live in registries outside it so they survive the swap.
- **A response that ends with its head stays one HEADERS frame** on HTTP/2 and HTTP/3 (`BodyLength::None`
  with `bodiless_length` `0`): a gRPC trailers only error split into HEADERS plus an empty DATA would
  lose its status. HTTP/1 clients get `Content-Length: 0` instead.
- **An extended CONNECT is the WebSocket handshake it replaces** (RFC 8441, RFC 9220): `fields.rs` accepts
  `:protocol websocket` only because we advertise SETTINGS_ENABLE_CONNECT_PROTOCOL, and rebuilds it as
  `GET` + `upgrade: websocket`, so routing and forwarding see one form. The proxy makes the upstream's
  `Sec-WebSocket-Key` (`websocket.rs`) and refuses a 101 whose `Sec-WebSocket-Accept` does not match; the
  client gets 200, and `mux_io.rs` makes the stream a byte stream for `copy_bidirectional`.
- **Only protocols with separate request and response channels detach the body**
  (`Downstream::detach_body`: HTTP/2 and HTTP/3). On HTTP/1 the body shares the socket with the response
  and the request is always sent first.
- **Active health state is keyed by (upstream, check settings)** (`checks.rs::Checks`), never by the
  upstream alone: two routes checking one upstream differently cannot overwrite each other's verdict, and
  a changed check starts fresh. Balancers read it with one atomic load; the probes run on the main
  runtime under one supervised task, each bounded by its `timeout`.
- **A healthy upstream's breaker costs a response two loads and no store** (`health.rs::responded`), so
  the accounting adds no cross core cache traffic on the hot path; the `p2c_ewma` latency average is
  updated only on routes that use it.
- **Reload is atomic, ports included.** `Listeners::reload` binds every new port before the config goes
  live, so a bind failure leaves config and ports unchanged; a port switching between plain HTTP and TLS
  keeps its socket (the old loop is stopped and awaited first); removed ports stop accepting while their
  open connections finish (`caph-proxy/src/server.rs`, `tests/listeners.rs`).
- **An upgrade never stops the old accept loops before the child serves.** The old process first runs
  the replacement's `check`, then forks/execs it with a version 2 manifest (`CAPH_HANDOVER_V1`, split
  across bounded 64 KiB `CAPH_HANDOVER_V1_<k>` chunk variables whenever large worker and port counts
  would approach Linux's 128 KiB per string limit) carrying its worker TCP sockets (`t{index}`), per
  worker `SO_REUSEPORT` QUIC UDP sockets (`u{index}`), and admin Unix listener; version 1 single UDP
  socket manifests (`u,{port},{fd}`) remain decodable for rolling upgrades from older binaries and run
  in worker 0 compatibility mode with `PMTUDISC_DO` enabled on adoption. `pre_exec` clears FD_CLOEXEC only
  in the child. The child validates the manifest and socket ports, binds any new Caphfile ports, drops
  removed ports, registers the inherited sockets on the matching worker runtimes, and starts TCP/admin
  serving while gating all worker QUIC reactors behind `quic_gate`. Only then does it send the ready byte.
  A check, bind, adoption, or startup failure before that byte leaves the old process serving. The old
  process sends systemd `MAINPID=<child>`, stops and awaits its TCP accept tasks and all worker QUIC
  reactors, then sends the activation byte. The child opens `quic_gate` so all worker UDP reactors begin
  reading, sends `READY=1`, and runs the watchdog; the old process finishes its in flight TCP requests
  during its normal grace period. A response that promised keep alive before shutdown began is honored:
  the connection's next request is answered with `Connection: close` instead of the socket closing under
  the client (the same holds for a plain stop), so a handover under keep alive load fails no request.
  After handover each listening descriptor has one accepting/receiving process: the child. Both processes
  briefly hold descriptor references, which keeps queued TCP connections on the same kernel sockets while
  the old accept loops stop. QUIC connection state cannot cross processes; the old reactors stop reading at
  activation and their QUIC connections end when the old process exits. Clients must reconnect or use TCP.
  A timeout or child exit before the ready byte keeps the old process in charge (`caph/src/handover.rs`,
  `caph-proxy/src/listeners.rs`).
- **Certificates load before a config is accepted and stay strictly scoped per port.** `Shared::reload` reads
  every `tls` file first and swaps certificates only if all of them load and match their keys. Each TLS
  listener port owns an isolated `PortTls` entry (`runtime.rs`) with its own `CertStore`, TCP and QUIC
  `rustls::ServerConfig`, and persistent per port `Ticketer`, so file certs, `fallback` defaults, and TLS
  session tickets never leak across ports while session resumption survives reloads on the same port.
  Supervised `watch_tls_files` polls on disk file stamps every second, checks post read stamp stability before
  publishing, applies exponential backoff with keyed operator alerts on persistent failures, and propagates
  blocking panics to the supervisor. `watchdog.rs` and `status.rs` scan every per port store so distinct certs
  for the same hostname never miss expiry alerts.
- **TLS EOF without close_notify is an error** (`UnexpectedEof`), never a clean end of a body.
- **Certificates have two sources.** Each `CertStore` layers `tls` files (replaced per reload or file rotation)
  over managed ACME certificates (propagated from `caph-acme/src/manager.rs` strictly to ports naming those
  managed hosts); neither swap clobbers the other.
- **In process modules (`module`) run safely on bounded scratch and at most once.** Custom binaries register
  handlers via `ModuleRegistry` and `caph::main_with_modules` (`caph-proxy/src/module.rs`, `caph/src/lib.rs`),
  validated during `caph check`, startup, and reload (`runtime::validate_modules`). HTTP/1.1 supplies
  `ModuleHeaders::Head` by default across both the synchronous turn engine (`h1_turn.rs`, copying from the
  borrowed head without reparsing) and async paths (`server.rs`) regardless of `Module::needs_headers`;
  modules that never read request headers may explicitly opt in via `Module::accepts_empty_headers` (default
  `false`) to receive `ModuleHeaders::Empty` consistently across all HTTP/1.1 paths. HTTP/2 and HTTP/3 supply
  `ModuleHeaders::Fields` inline, with `Module::needs_headers` (default `true`) only gating whether multi
  cookie HTTP/2 or HTTP/3 requests fall through to `serve_request` so `cookie` lines join with `"; "` per
  RFC 9113 section 8.2.3. Async HTTP/1.1, HTTP/2, and HTTP/3 fast paths share a byte capped thread local
  scratch pool (`MODULE_SCRATCH_POOL`), while the synchronous HTTP/1.1 turn engine (`h1_turn.rs`) keeps a
  worker owned reusable `ModuleScratch` inside `TurnWork` (replacing it on panic). Every metadata query
  (`accepts_body`, `max_body_bytes`, `needs_headers`, `accepts_empty_headers`) and `Module::handle` call runs
  through `module::invoke_*` inside `catch_unwind` (discarding tainted scratch, recording a `Blame::Ours`
  anomaly, safely dropping any caught panic payload inside a nested `catch_unwind`, and answering `500` with
  the matched generation's site headers while suppressing body bytes on `HEAD` per RFC 9112 section 6.3
  without tearing down the connection, plain reactor, or QUIC reactor). Committed `Module::handle` calls
  execute at most once (pre execution fallbacks to the owned async path may requery metadata before invoking
  `Module::handle`, and already produced responses queue under flow control or large payloads with zero body
  copy on HTTP/3 instead of redispatching), sanitize status and headers, and suppress bodies on `204`, `304`,
  and `205`.
- **An issued certificate is checked before it is stored or served**: it parses, names every requested
  identifier, and matches the key we generated (`protocol.rs::check_issued`). Stored ones are rechecked on
  load, and live under a per CA directory so a staging certificate is never served in production.
- **Static files are contained by the file opened and hide dotfiles by default**: after `open`, the real
  path from `/proc/self/fd` must sit under the canonical root, so a symlink swapped in mid request cannot
  escape it. Any dotfile or hidden directory segment (such as `.git`, `.env`, `.htpasswd`) in either the
  request path or the resolved path returns `404`, except the top level `/.well-known/` directory
  (RFC 8615); `ENAMETOOLONG` also maps to `404` (`caph-files/src/resolve.rs`).
- **The per thread static file cache is bounded, fail closed, and variant accurate.** `caph-proxy/src/files/`
  (`mod.rs`, `cache.rs`, `resolve.rs`, `send.rs`) keeps a thread local `Arc<Mutex<FileCache>>` filled lazily
  for direct small files and ready packed sidecars up to 512 KiB in a flat `HashMap` with inline plus heap
  memory accounting and sparse capacity shrinking. Fallback `try` rewrites (`tryFiles`) are never cached so
  arbitrary fallback paths cannot flood the table, and `ELOOP`, `ENXIO`, non regular, empty, or stale
  sidecars older than the base file fall back cleanly (`caph-files/src/resolve.rs`). Entries are keyed by
  `FileCacheKey` (server instance, config generation, site, and route) plus path; each thread clears its
  cache lazily on the next lookup after a config reload, while monotonic generation checks ensure stale in
  flight work from an older reload cannot wipe or overwrite newer state. Before `spawn_blocking`, requests
  clone the originating `Arc<Mutex<FileCache>>` into `RevalidateGuard` and completion paths so HTTP/3 async
  task migration always releases leases, publishes, and invalidates on the originating cache. Global
  monotonic observation sequences and fixed size hashed tombstones (256 slots plus a rising floor, zero heap
  path storage) preserve observation order across invalidations, LRU evictions, and over budget removals so
  delayed completions never resurrect removed or invalidated entries and delayed errors never wipe newer
  snapshots. Cached bodies pass as owned `Arc<[u8]>` across `spawn_blocking` and through HTTP/2 and
  HTTP/3 (`BodySink::data_shared`), while HTTP/1.1 splits cached bodies above 256 KiB into per chunk idle
  timeout writes. Post read `fstat` mismatches on buffered reads (up to 512 KiB for direct files and
  sidecars, and up to 1 MiB for buffered dynamic compression) retry up to 3 times and otherwise invalidate
  fail closed without publishing stale metadata; larger streamed files and cold `206` range slices stream
  straight from disk after metadata selection. After 1 second (jittered up to `REVALIDATE_JITTER_MS = 150 ms`
  per worker to prevent synchronized stat storms), entries revalidate `FileIdentity` (`dev`, `ino`, `len`,
  `mtime`, `ctime`) asynchronously via nonblocking stale while revalidate (`BgRefreshGuard`, keeping fast
  path requests warm without blocking the connection turn) and a 16 shard cross worker `StatOracle`
  (`ORACLE_SHARDS = 16`, bounded `50 ms` `ORACLE_WAIT_WINDOW`) that shares confirmed unchanged metadata probes
  across workers under a bounded 250 ms revalidation lease with a drop guard releasing the slot on
  cancellation; stale hits serve for at most 2 seconds (`MAX_STALE_AGE`) while revalidation runs, and disk
  errors remove the cached entry fail closed. Every mutation, replacement, deletion, invalidation, or eviction
  of `FileCache` on any thread (including `caph-fs-*` pool threads) bumps its monotonic atomic invalidation
  epoch so the owning worker's `thread_local!` `FRONT_CACHE` clears stale entries immediately on one `Acquire`
  load without cross worker cache line bouncing, and `FRONT_CACHE` only caches a 250 ms `inflight_until` lease
  when the FS pool actually accepts the background refresh job. Base, dynamically compressed, and sidecar variants derive 128 bit
  strong entity tags from full local `FileIdentity` (`Validators::from_identity`,
  `Validators::for_identity_encoded`, `Validators::for_sidecar_identity`, `evaluate_representation`), with
  `HEAD` and `GET` agreeing on dynamic compression headers and validators; redeploys, metadata changes, or
  separate hosts therefore produce distinct tags for identical bytes, and rapid equal length in place
  overwrites within one coarse timestamp tick on older kernels can share timestamps. Each cached identity and
  sidecar variant also stores optional `PrebuiltHeads` (one shared `Arc<[u8]>` holding the preformatted
  HTTP/1.1 response head, a stateless HPACK header block for HTTP/2, and a stateless QPACK header block for
  HTTP/3 when the site uses static `response_headers`), accounted inside `bytes_used` and `total_bytes`.
  `Date` and per connection `Alt-Svc` are never baked into shared `PrebuiltHeads`, preventing cross port
  leaks when one site binds multiple listeners. HTTP/1.1 (`server.rs`), inline HTTP/2 (`h2/mod.rs`), and
  inline HTTP/3 (`h3/conn.rs`) all share `server.rs::try_fast_static` and `files::try_fast_static_hit`,
  gating on canonical queryless paths, host/port/SNI agreement, empty `rate_limits`, direct `Handler::Files`,
  static `response_headers`, disabled `access_log`, no conditional or range headers, no dynamic compression,
  bounded staleness, a connection cached `Runtime` refreshed only on generation changes, and an atomic
  `shutdown_rx` check. Pre encoded HTTP/2 and HTTP/3 static headers use stateless HPACK and QPACK without
  dynamic table indexing to avoid per request encoding CPU, and the static fast paths run when
  `accessLog off` is set.
- **A compressed stream never sits in the encoder while we wait**: `pump.rs::pump` gives the upstream
  2 ms (`COALESCE`) to continue a burst, then flushes the encoder (gzip/deflate sync flush, a zstd block, a
  byte aligned Brotli meta block) before blocking, and never writes a zero size chunk (it would end the
  body). This relies on `BodySource::fill` being cancellation safe.
- **Large plain bodies never enter user space.** A `Content-Length` body of 64 KiB or more, not reencoded,
  to a plain HTTP/1.x client is spliced upstream socket → pipe → client socket (`caph-proxy/src/splice.rs`).
  The pipe is filled only when empty and drained only while it holds bytes, so a blocked splice always means
  the socket (never the pipe) is not ready and tokio's readiness stays exact. Bytes that came with the
  upstream's head go first through the normal write, joined to the response head.
- **The admin API listens on a Unix socket only.**
- **`DNS-01` never flaps.** An exact name moves onto its base's wildcard as soon as the base is ready, and back
  to its own certificate only after 5/6 of the wildcard's life (`caph-acme/src/units.rs::dormant`), so a
  readiness blip orders nothing and no certificate is ordered twice.
- **Names from DNS answers are escaped when printed** (`caph_dns::wire::Name`'s `Display`, RFC 1035 section
  5.1): a hostile answer cannot fake a label boundary or put control characters in a log line or terminal.
- **Every client connection is admitted before it costs anything** (`caph-proxy/src/admission.rs`): TCP at
  accept, before the TLS handshake, and QUIC at its first Initial, against `max_connections`. The
  per client share (IPv4 address or IPv6 /64; IPv4 mapped peers count as IPv4) is checked at accept for TCP
  and for Retry validated QUIC connections, and after the handshake for unvalidated QUIC Initials whose
  source address can be forged until then (RFC 9000 section 8). Under unvalidated handshake spikes or
  admission pressure (`h3/mod.rs`), stateless QUIC Retry validates addresses before allocating state so
  spoofed UDP floods cannot exhaust `max_connections`. The `Admitted` guard lives in the active connection
  task, or in the plain idle registry while parked, so closing, expiry and failed wakeup give its slots back
  (`tests/limits.rs`, `tests/idle_park.rs`, `tests/h3.rs`).
- **Unix domain socket upstreams fail closed and stay kernel portable.** `caph-config/src/values.rs`
  accepts only absolute filesystem paths of at most 107 bytes (`sockaddr_un.sun_path`) with no `..`,
  abstract `@`, authority, trailing `/`, control bytes, or TLS. `UpstreamStream::as_tcp()` returns `None`
  for `Unix` so large bodies copy cleanly instead of hitting `splice(2)` `EINVAL` on Linux kernels below
  6.5, while `is_plain()` keeps byte zero `HeadNotSent` stale pool recovery (`h1up.rs`). Active
  `healthCheck` probes default to `localhost` for `Host` and `:authority` (RFC 9110 section 7.2, RFC 9113
  section 8.3.1), and dial errors return 502 `Proxy-Status` without leaking filesystem paths.
- **Per visitor rate limiting is fixed memory, race free, and rewrite safe.**
  `caph-proxy/src/ratelimit.rs` enforces exact integer nanosecond GCRA across 64 cache line padded shards
  of 8 way set associative tables (32,768 slots, ~576 KiB per rule, zero per request allocation) with
  `min_tat` eviction that reclaims refilled slots losslessly first and keeps active abusers pinned under
  IP spray floods. Direct peers always key on canonical socket IP (IPv4 `/32`, IPv6 `/64`); `trustedProxies`
  peers run a zero allocation single pass equivalent to a right to left `X-Forwarded-For` walk that fails
  closed on malformed or empty tokens. HTTP/1.1, HTTP/2, and HTTP/3 share one limiter per rule, checked
  before routing and rechecked after `Handler::Rewrite` if the target matches a different rule, answering
  `429 Too Many Requests` with stack formatted `Retry-After` (RFC 6585 section 4, RFC 9110 section 10.2.3)
  and zero `Blame::Ours` anomalies. Unchanged rules keep their live buckets across `Shared::reload`.
- **Slow attack defenses bound headers, active backpressure, and kernel teardown without false positives.**
  `readHeader` enforces a hard wall clock deadline on brand new silent HTTP/1.1 sockets (`!served`),
  HTTP/1.1 request heads, TLS handshakes, QUIC handshakes (`started + handshake_timeout`, immune to
  decrypted `PING` extension), HTTP/2 prefaces, partial frames, and `CONTINUATION` blocks, and HTTP/3
  `HEADERS` frames (with an H3 junk frame token bucket closing empty `DATA` or unknown frame floods with
  `H3_EXCESSIVE_LOAD`). `RateWatch` (`caph-proxy/src/slow.rs`, 32 bytes, `Copy`, integer `u128`, capped 5s
  grace) meters only active blocked client reads (R.U.D.Y., returning `408`) and active client write
  backpressure (Slow Read across H1 `conn.rs`/`splice.rs`, H2 `h2/mod.rs`, and H3 `h3/conn.rs`), taking
  zero syscalls and zero allocations on fast `Poll::Ready` writes and charging nothing during upstream
  think time, SSE pauses, or quiet WebSockets (WebSocket `copy_bidirectional_until_idle` tracks per
  direction write stalls independently). Linux `TCP_USER_TIMEOUT` (`30s`, RFC 5482) applies on listeners
  and accepted sockets (`TCP_DEFER_ACCEPT` stays off so silent sockets reach `accept` and count toward
  `maxConnectionsPerClient`), while `SO_LINGER(1, 0)` (`caph-sys/src/socket.rs::set_linger_abort`) is
  restricted strictly to confirmed slow attack aborts and never used on normal closes or admission refusals.

## Concurrency model

- **Thread per core workers** (`caph-proxy/src/workers.rs`): one thread per core, each with a single threaded
  tokio runtime (`event_interval(16)` so worker accept roots and reactors run promptly ahead of task queues),
  best effort cpuset CPU affinity (`caph_sys::allowed_cpus` and `pin_current_thread_to_cpu` when
  `count > 1 && count == allowed_cpus.len()`, logging once on failure, and restoring the full inherited CPU
  mask on Tokio `spawn_blocking` threads via `set_current_thread_affinity` in `on_thread_start`), and its own
  `SO_REUSEPORT` socket per port (`listeners.rs`). `WorkerBalance` spreads burst TLS accepts by
  `(active_conns, in_flight_pending)` (since handshaking sockets already hold `WorkerConnGuard`) with strided
  per worker peer probes so early handshake finishers cannot hoard established sockets, while falling back to
  least `(in_flight_pending, active_conns)` when local Stage 1 TLS permits are saturated. A connection, its
  HTTP/2 or HTTP/3 streams, its per worker QUIC reactor (`h3/reactor.rs`), and its pooled upstream connections
  (`upstream.rs` keeps the idle pool per worker) stay on one thread, so no request wakes another thread. A
  preliminary plain bind precedes the reuseport group best effort, so a port another process already listens
  on fails loudly instead of being shared. Control work (ACME, admin socket, watchdog, upstream refresh) runs
  on the main multi thread runtime.
- Active TCP connections start on a compact Tokio task, proven plain HTTP/1.1 keep alive connections
  promote after `REACTOR_PROMOTE_AFTER_REQS` requests into each worker's `PlainH1Reactor` (`h1_reactor.rs`),
  and established HTTP/2 TLS connections enroll conditionally into each worker's transport independent
  `H2Reactor` (`h2/reactor.rs`, defaulting to buffered `RawRustlsStream` with `GatherSlab` and supporting
  opt in `RawKtlsStream` under `CAPH_KTLS=1`, falling back to Tokio `Driver` when the 4096 slot slab is
  full, the reactor is unavailable, or shutdown has begun), both driven inside the worker accept root
  alongside listeners with bounded budgets, panic isolation, backoff on persistent epoll or rebuild errors,
  shutdown drain, and seamless handoff to Tokio or `idle.rs`
  (HTTP/3 connections instead run inside each worker's single task QUIC reactor, spawning tasks only for slow
  path request streams). After each response a plain HTTP/1.x keep alive connection
  stays active for a quiet window that follows its rhythm (`server.rs::quiet_window`): 10 ms for a new
  connection or a pipelined head, three times its last pause for pauses up to 1 s, so a steady client never
  pays a park and a wake per request; a slower one parks at once. The window only sheds the task: bytes
  ready when the task runs are served however late the poll, and a wait still pending at the boundary
  parks, never closes (`conn.rs::read_head_park`). A parked socket holds no task. Each worker has one
  registry (`idle.rs`), used only at idle transitions, never on the request hot path:
  - warm (`idle_warm.rs`): a connection whose last pause was under 5 s keeps its Tokio registration and
    a small waker, so its next request costs no system call beyond an active connection's. After 5 s of
    quiet it cools into the cold tier; it parks warm only when its idle deadline is further away than that.
  - cold: the registry's own epoll (level triggered, one shot, token = dense slot index). A slot holds the
    socket, admission guard, port and a millisecond deadline; the peer address is recovered from the
    socket. An indexed deadline heap handles timeout changes after reload and inspects only its root. A
    socket parked before keeps its disarmed registration and is rearmed (EPOLL_CTL_MOD). On readiness the
    registry reads the request itself and starts a new active task.
  The registry task sleeps until the earliest cold deadline or warm cooling, and beats at least every
  supervision tick. Shutdown and binary upgrade close parked sockets promptly (RFC 9112 section 9.6);
  active requests still drain. TLS, HTTP/2 and tunnels do not park. `struct epoll_event` is packed only
  on `x86-64` (16 bytes on `aarch64`); `caph-sys` follows the kernel ABI per architecture.
- Upstream host names are resolved by a background task; the request path never calls the resolver.
- Long lived tasks (accept loops, QUIC endpoints, the ACME manager, the `acme_dns` listener and readiness
  probe, `watch_tls_files`, upstream refresh, allocator reclaim, the admin socket, the watchdog) run under `supervise`: a panic restarts them with backoff on the same bound socket or
  shared state, each beats a heartbeat, and the watchdog marks silent ones stuck and stops feeding
  systemd's watchdog. Per connection tasks are plain spawns: one bad request only loses itself.
- One ACME task (`Manager::run`) issues and renews certificates one unit at a time, and between
  issuances fetches renewal information (RFC 9773) for each certificate when it is due. A per name file lock
  (`File::try_lock`) keeps two Caph processes sharing `storage` from issuing the same certificate twice.

After a burst reaches at least 128 admitted connections and falls to one eighth
or less for 30 seconds, `caph/src/memory.rs` asks GNU libc to return whole
free heap pages with `caph-sys/src/memory.rs::trim_allocator`. Polls are five
seconds apart and trims at least a minute apart; each trim forgets the old peak.
The libc call runs on a blocking thread under a supervised `memory reclaim`
task, with no request locks. It never frees live buffers, cache entries or pooled
connections and cannot promise a return to the startup RSS: fragmentation and
live state still occupy memory. On non GNU Linux targets the call does nothing.
Before starting threads the process disables transparent huge pages with
`prctl(PR_SET_THP_DISABLE)`. On a host set to `always`, sparse live buffers can
otherwise keep or repromote huge regions despite freeing and trimming their
other pages. This setting applies only to Caph's address space; the host
policy is not changed. A failed prctl is reported at startup.

## Caphfile names

`caph-config/src/names.rs` owns exact public spellings and compatibility aliases
per context. Preferred names are camelCase: `reverseProxy`, `serveFiles`,
`compress`, `reply`, `healthCheck` and `maxConnectionsPerClient`. They compile
into the same immutable models and handlers as existing Caphfiles. Names are
resolved only where a directive or option is expected; paths, header fields,
body text and arbitrary values are not rewritten. Typos are rejected with a
suggestion using the preferred name.

`caph-config/src/upstreams.rs` parses app address lists separated by commas or
whitespace. Quoted tokens remain single addresses; leading, repeated and final
commas and empty values are rejected, preserving source positions. The existing
Caphfile fuzz target covers this parser, with preferred syntax corpus seeds.

## Adding a Caphfile directive

`import-caddy` keeps Caddy's input language and emits preferred Caphfile names
and comma separated app lists. Translation and evaluation order are owned by
`caph-config/src/caddy.rs`; `caddy/parse.rs` owns Caddy tokens and syntax,
`caddy/proxy.rs` owns upstream options, and `caddy/words.rs` owns snippets,
matchers, placeholders and quoting. Literal header values and response bodies
are not renamed. A comma inside one Caddy upstream argument is rejected rather
than interpreted as several Caphfile app addresses.

1. Add its preferred name and exact aliases to the appropriate list in
   `caph-config/src/names.rs` (`SITE` for a site directive; `GLOBAL` for global options),
   plus a compile function in `directives.rs` or `global.rs` that turns its arguments into a `Handler` variant or a route
   option in `model.rs`. `parse.rs` is generic and needs no change.
2. Test accepted and rejected forms next to the function. Validation errors must carry the directive's
   line and column (`ConfigError::at`) and a hint where one helps.
3. Behaviour: implement the handler in `caph-proxy`, with an integration test in `caph-proxy/tests/`.
4. Document it in `docs/caphfile.md` and add it to the "Where to change things" table if it is a new area.
