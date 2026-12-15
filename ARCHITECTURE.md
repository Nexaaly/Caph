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
 ├─ caph-tls        async rustls adapter, SNI certificate store, self-signed certs       built
 ├─ caph-acme       ACME client, JWS, CSR, storage, renewal scheduler, DNS-01 planning    built (HTTP-01, DNS-01, ARI)
 ├─ caph-dns        delegated ACME authoritative zone and bounded stub resolver         built
 ├─ caph-files      static files: try_files, index, conditional and range requests        built
 ├─ caph-codec      JSON, dates, base64, DER, DEFLATE/gzip/zlib, zstd, Brotli             built
 └─ caph-sys        our own FFI for the few OS calls std lacks                           built (IPV6_V6ONLY, UDP bind, RLIMIT_NOFILE)
```

`caph-cache` is a separate workspace crate depending on `caph-http` and
`caph-codec`; `caph-proxy/src/cache/` serves from it.

## CLI and shell setup

`caph/src/main.rs` owns process/runtime setup and serving commands;
`commands.rs` owns one-shot config checks, admin requests and completion
commands. `completion/` embeds the Bash script in the binary and installs
it in the invoking user's data directory. It adds one managed loader block
to `.bashrc` and the selected existing Bash login profile, preserving existing
text and in-home symlinks. A login profile is created only when none exists. The effective
UID comes from the small Linux FFI in `caph-sys/src/identity.rs`. Setup refuses
files owned or writable by another user and custom completion scripts.
Ordinary commands in a non-root Bash terminal attempt setup before dispatch;
serving, help/version, translation and redirected output skip it. Completion
setup never runs on a request path or in a service background task.

## Delegated DNS-01

`acme_dns <zone>` validates certificates over DNS-01 (RFC 8555 section 8.4) through a zone delegated to this
server, so wildcards need no DNS provider API and no secrets on the server:

- **Answering** (`caph-proxy/src/dns.rs`, supervised as `dns`): UDP and TCP on the configured port, bound
  without `SO_REUSEPORT` and retried every 5 s while busy (which also covers `caph upgrade`, whose
  handover carries only the HTTP sockets). Each query takes a snapshot: the zone from `acme_dns` and the TXT
  values `caph-acme/src/challenge.rs` holds for `<base>.<zone>`. `caph-dns` does the wire work: the parser
  rejects malformed names, pointers and records before policy runs; the answerer keeps AA on in-zone negative
  replies, answers empty non-terminals with NODATA from the published owner list, returns a one-second SOA
  with negative answers and never recurses; a per-prefix token bucket drops floods.
- **Planning** (`caph-acme/src/units.rs`, pure): each name's base, a wildcard unit `[b, *.b]` per base, an
  exact unit per exact name, and the dormant rule. `state.rs` holds units, readiness and certificates, picks
  the next job and the method per unit, and serves each name the longest-lasting certificate covering it.
- **Readiness** (`caph-acme/src/dns01.rs`, supervised as `acme dns probe`): per base, publish a random value
  and resolve `_acme-challenge.<base>` the way the CA will; any value from the last 24 hours proves the
  chain. When it fails, `diagnose` names the first broken link (the signpost CNAME, the NS delegation, a DS
  record, the name server answering). Timeouts are inconclusive and keep the previous verdict.
- **Ordering** (`protocol/authz.rs`): every TXT value of an order is published before any challenge is
  triggered, since `b` and `*.b` share one owner name; a DNS failure of a dns-01 order marks the base not
  ready.
- **Guidance**: `caph check` (`caph/src/dnscheck.rs`) checks the same links, plus CAA
  (`caph-acme/src/caa.rs`, RFC 8659 and 8657), and prints the records to add; `status` shows `acme.dns`.
- **Tests**: `caph-dns/tests/{dig,unbound}.rs` for interop; `caph-proxy/tests/acme_dns01.rs` runs Pebble
  against a scripted recursive resolver (`caph-dns/src/testing.rs`, feature `testing`) that forwards the
  zone to our own listener.

## Shared response cache

`caph-cache` accepts the proxy's canonical scheme, authority and target URI,
request fields, response metadata, and an injected clock. It stores only complete
GET or HEAD responses. A HEAD-only entry cannot answer GET. Range and 206 are
bypassed. The shared-cache policy rejects `private`, `no-store`, `Set-Cookie`,
and unauthorised storage of responses to `Authorization` requests. Stricter than
RFC 9111, a request carrying `Cookie` shares only responses the origin marked
`public` or `s-maxage` (stored or served): a personalised page whose origin
forgot `private` never reaches another user. `Vary`
matches nominated request fields conservatively: field names are case-insensitive,
outer OWS is trimmed, duplicate lines are joined in order, and arbitrary field
values are not case-folded or reordered. `Vary: *` is not stored.

The store is sharded by the primary URI key. Each shard has a fixed slice of the
total byte budget and a CLOCK ring (second chance, O(1) per hit; a hit only sets a
reference bit) for complete immutable entries; the per-entry limit
also bounds a streaming fill. A dropped, rejected or invalidated fill wakes its
waiters, which can fetch independently. Unsafe successful responses cancel
in-flight fills as well as evicting existing entries, so an old fill cannot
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
with stale-if-error, or begin the fill; the body then flows through `Tee`,
which copies each chunk into the fill, and only a body that ended cleanly is
stored (a stored body is never spliced). An upstream that fails before
answering falls back to a stale entry the same way (`fail_or_stale`).
Revalidation sends the stored validators instead of the client's, whose own
conditionals are then answered from the refreshed entry. Invariants: a
WebSocket upgrade never reaches the cache; nothing is sent to the client
before the head decision, so a stored answer can still replace the
upstream's. Within stale-while-revalidate the stale entry answers at once and
`cache/background.rs` spawns the refresh under a global concurrency cap
(`MAX_REFRESHES`): the same exchange and hooks, with a client (`Discard`) that
keeps nothing. It transfers the `Fill` slot continuously into the spawned task
(`Fill::into_owned`) so one refresh runs however many requests arrive, reaches
its route through a `Weak<Runtime>` (`Arc::new_cyclic`), and races the exchange
against reload and shutdown watches so an old generation is cancelled instead
of poisoning a reused cache. Both foreground and background `Hooks` serialize
positive cache mutations (`observe_head`, `refresh_304`, `fill.begin`,
`writer.finish`) with `Shared::reload` via a generation guard while still
allowing in-flight unsafe methods to invalidate retained cache entries (RFC 9111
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
   `TCP_NODELAY` and takes a snapshot of the
   current `Arc<Runtime>` (config plus resolved upstream handles, `runtime.rs`) for this connection.
   On a TLS port, `handshake_then_serve` first runs the handshake through `caph-tls/src/stream.rs` under the
   header read timeout; `caph-tls/src/store.rs` picks the certificate from the SNI (exact, then one-label
   wildcard) and refuses unknown names. Everything below then reads and writes through the TLS stream.
   On a plain port, a `GET /.well-known/acme-challenge/<token>` for a token we published is answered from
   `caph-acme/src/challenge.rs` before host routing, so HTTPS redirects never swallow a validation.
2. The connection reads into its reusable buffer until `caph-http/src/h1/head.rs` returns a complete
   `RequestHead` (`conn.rs::read_head`). The header read timeout applies from the first byte. Parse errors
   map straight to 400/408/414/431/501 responses built by `caph-proxy/src/local.rs`, and the connection
   closes.
3. `caph-http/src/uri.rs` canonicalizes the path once: decode, remove dot segments, reject anything that
   escapes the root, smuggles a separator, or hides a dot segment behind parameters (`..;`). Routing uses
   it without path parameters (as Java upstreams do); forwarding re-encodes it keeping every octet the
   client encoded, except unreserved ones (RFC 3986 sections 2.2 and 6.2.2.2), so `%3B` is never turned
   into a parameter separator.
4. The router picks the site by Host (exact, then wildcard). On TLS, a Host whose certificate differs from
   the one the SNI negotiated gets 421. It then walks the site's routes **in file order**; the first
   matching route's handler runs. Handlers: `proxy`, `files` (`caph-proxy/src/files.rs`, deciding with
   `caph-files`), `respond`, `rewrite`, `redirect`, `header`. `encode` is a site setting applied as each of
   those writes its response (`caph-proxy/src/encode.rs`, compressing with `caph-codec`). The walk lives in
   `serve_request` in `server.rs`.
5. `proxy`: `caph-proxy/src/acquire.rs` chooses an upstream with the configured balancer (`balance.rs`,
   skipping upstreams whose circuit breaker is open, `health.rs`, or whose active checks failed,
   `checks.rs`) and checks out a pooled connection from `upstream.rs` (a liveness probe discards dead
   ones) or dials one, trying other upstreams on a connect failure. `caph-proxy/src/forward.rs` writes a
   freshly serialized request head (hop-by-hop headers stripped, `X-Forwarded-*` set, `Via` added),
   streams the body through `caph-http/src/h1/body.rs` (decode, then re-encode; never pass the client's
   framing through; `pump.rs`), reads the response head, forwards 1xx, then streams the response body
   back. Each outcome feeds the upstream's circuit breaker: 502/503/504, a response timeout or a broken
   response counts as a gateway failure, anything else closes it.
6. The upstream connection returns to the pool only if its response framing was complete and both sides
   allow keep-alive. The client connection loops to step 2, picking up a newer config generation if a reload
   happened.

## Life of a request (HTTP/2)

ALPN picks `h2` on TLS ports (`server.rs::handshake_then_serve`); there is no cleartext HTTP/2 (h2c).

1. `caph-proxy/src/h2/mod.rs` runs one driver task per connection: a hand-written poll loop that applies
   commands from stream tasks, flushes queued response data, dispatches protocol events, writes, then reads.
   All wire rules live in `caph-http/src/h2/server/` (sans-IO: bytes in, events and bytes out).
2. A complete request field section is HPACK-decoded, validated (RFC 9113 sections 8.2 and 8.3,
   `caph-http/src/fields.rs`) and rebuilt as an HTTP/1.1 head that the strict HTTP/1.1 parser checks
   again, so routing and header handling have one code path.
3. Each request runs as its own task over `caph-proxy/src/mux.rs::MuxStream`, which implements
   `Downstream`; `serve_request` and every handler are the HTTP/1.1 ones. Request body chunks reach the task
   through a shared queue, and their flow-control window returns as the handler consumes them. Response data
   goes back as commands; the task waits while more than 128 KiB of it is queued.
4. When the handler returns, dropping the stream tells the connection it is done, which frees its slot in
   `max_concurrent_streams`.

## HTTP/2 to upstreams (gRPC)

`caph-http/src/h2/client/` is the sans-IO upstream HTTP/2 connection: the client preface, odd-numbered
request streams, the server's SETTINGS and flow-control windows, response and trailer validation, DATA
length checks, and resets and GOAWAY retryability reported as events. `caph-proxy/src/h2up/` drives it:

1. A route whose upstreams are `h2c://` or `transport http2` takes `h2up/exchange.rs` instead of the
   HTTP/1.1 flow in `forward.rs`. The request head is built by the same `headers.rs` code through a
   `RequestSink` (`RequestFields` turns `Host` into `:authority` and drops connection-specific fields).
2. `h2up/mod.rs::H2Conn` is one pooled connection per worker thread (`upstream.rs::H2Slot`), usable once
   the server's SETTINGS arrived. Its protocol state sits behind a mutex shared by its driver task (socket
   I/O, dispatching events to per-stream slots) and the requests on it; `open` answers at once, so a full
   connection passes the request on, and requests arriving while one connection is being dialed wait for
   it instead of dialing their own.
3. `h2up/stream.rs` is one request: an `Upload` (a `BodySink` that waits while 128 KiB are queued) and a
   `Download` (a `BodySource` returning window credit per chunk). When the client is HTTP/2 or HTTP/3,
   `Downstream::detach_body` hands the request body out as its own source and both directions run at once
   (gRPC bidirectional streaming); an HTTP/1 client's body goes first.

## Life of a request (HTTP/3)

Every TLS port also binds the same port over UDP (`server.rs::Listeners`); TCP responses then carry
`Alt-Svc: h3=":port"` (RFC 7838), which is how browsers find it. Failing to bind UDP only disables HTTP/3.

1. `caph-proxy/src/h3/mod.rs::endpoint` reads datagrams and routes them with `caph-quic/src/endpoint.rs`:
   our connection IDs map to a connection from any address; an Initial Destination Connection ID (client
   chosen, or our Retry SCID after Retry) maps only together with the client's address; unknown versions get
   Version Negotiation, unknown short headers a stateless reset. When unvalidated in flight handshakes or
   overall admission pressure reach the automatic threshold (`RetryPolicy::Auto`), unvalidated Initials
   receive a stateless QUIC Retry packet (RFC 9000 sections 8.1.2 and 17.2.5; RFC 9001 section 5.8) carrying
   an ephemeral AES-256-GCM token (`caph-quic/src/retry/mod.rs`) bound to the canonical client IP and UDP
   source port, original DCID, Retry SCID, and monotonic timestamp with rotating keys and a fixed size O(1)
   anti replay filter (`caph-quic/src/retry/replay.rs`).
   Invalid, expired, or replayed tokens receive a compact stateless Initial `CONNECTION_CLOSE`
   (`INVALID_TOKEN`, `0x0b`) without allocating connection state or taking an admission slot.
2. A padded Initial (direct when quiet, or carrying a validated Retry token) creates a
   `caph_quic::conn::Connection` and a driver task (`h3/driver.rs`). A connection accepted after Retry
   derives Initial keys from the Retry SCID (RFC 9001 section 5.2), emits both
   `original_destination_connection_id` and `retry_source_connection_id` (RFC 9000 sections 7.3 and 18.2),
   and lifts the 3x anti amplification cap at once. The driver
   owns the QUIC state and the HTTP/3 state (`caph-http/src/h3/`), receives its datagrams over a bounded
   channel and sends on the shared socket. New connection IDs are reported to the endpoint before the
   packet announcing them leaves, and the endpoint applies route changes right before routing each
   datagram, so a client switching IDs is never answered with a stateless reset.
3. QUIC (`caph-quic/src/conn/`) does the handshake through `rustls::quic`, packet protection, ACKs, loss
   recovery and congestion control (NewReno with pacing), and flow control; HTTP/3 reads the request
   stream's frames, QPACK-decodes the field section (`caph-http/src/qpack/`) and validates it with the same
   `fields.rs` rules as HTTP/2.
4. The request runs as a task over the same `MuxStream`; the driver turns its commands into HEADERS and
   DATA frames and moves them into QUIC stream buffers as they have room.

## Invariants (read before touching parsing, routing or forwarding)

- **Framing is ours.** Content-Length plus Transfer-Encoding, non-final `chunked`, bare CR/LF, obs-fold,
  whitespace before a colon and duplicate differing Content-Length are all rejected (RFC 9112 sections 6.3
  and 11). Bodies are always re-framed on the way out.
- **Paths fail closed.** `%2F`, `%5C`, `%00` and dot segments that climb above `/` are 400, never
  normalized silently (RFC 3986 section 5.2.4).
- **Headers named by `Connection` are removed before we add our own**, and `Connection` can never remove
  Host, Content-Length or Transfer-Encoding.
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
  from the HTTP/2-sized budget and exhaustion ends the connection with H3_EXCESSIVE_LOAD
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
- **A server processes no 1-RTT packet before the handshake completes** (RFC 9001 section 5.7), and drops
  Initial keys on the first Handshake packet and Handshake keys at completion (section 4.9).
- **Retries never duplicate work.** A connect failure may move to another upstream (`retry N`), since
  nothing was sent. A dead pooled connection is retried once only when no response byte arrived and the
  request is replayable: no body, and an idempotent method or an `Idempotency-Key` header.
- **Config is immutable once compiled.** A reload builds a new `Config` and `Runtime`; pools, health state
  and certificates live in registries outside it so they survive the swap.
- **A response that ends with its head stays one HEADERS frame** on HTTP/2 and HTTP/3 (`BodyLength::None`
  with `bodiless_length` `0`): a gRPC trailers-only error split into HEADERS plus an empty DATA would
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
  the accounting adds no cross-core cache traffic on the hot path; the `p2c_ewma` latency average is
  updated only on routes that use it.
- **Reload is atomic, ports included.** `Listeners::reload` binds every new port before the config goes
  live, so a bind failure leaves config and ports unchanged; a port switching between plain HTTP and TLS
  keeps its socket (the old loop is stopped and awaited first); removed ports stop accepting while their
  open connections finish (`caph-proxy/src/server.rs`, `tests/listeners.rs`).
- **An upgrade never stops the old accept loops before the child serves.** The old process first runs
  the replacement's `check`, then forks/execs it with a manifest of its worker TCP sockets, QUIC UDP
  sockets and admin Unix listener. `pre_exec` clears FD_CLOEXEC only in the child. The child validates
  the manifest and socket ports, binds any new Caphfile ports, drops removed ports, registers the
  inherited sockets on the matching worker runtimes and starts TCP/admin serving. Only then does it
  send the ready byte. A check, bind, adoption or startup failure before that byte leaves the old
  process serving. The old process sends systemd `MAINPID=<child>`, stops and awaits its TCP and QUIC
  accept tasks, then sends the activation byte. The child starts UDP reads, sends `READY=1`, and runs
  the watchdog; the old process finishes its in-flight TCP requests during its normal grace period.
  A response that promised keep-alive before shutdown began is honored: the connection's next
  request is answered with `Connection: close` instead of the socket closing under the client (the
  same holds for a plain stop), so a handover under keep-alive load fails no request.
  After handover each listening descriptor has one accepting/receiving process: the child. Both
  processes briefly hold descriptor references, which keeps queued TCP connections on the same
  kernel sockets while the old accept loops stop. QUIC connection state cannot cross processes; the
  old endpoint stops reading at activation and its QUIC connections end when the old process exits.
  Clients must reconnect or use TCP. A timeout or child exit before the ready byte keeps the old
  process in charge (`caph/src/handover.rs`, `caph-proxy/src/listeners.rs`).
- **Certificates load before a config is accepted.** `Shared::reload` reads every `tls` file first and
  swaps the `CertStore` only if all of them load and match their keys; the one `rustls::ServerConfig`
  lives for the whole process, so session tickets survive reloads.
- **TLS EOF without close_notify is an error** (`UnexpectedEof`), never a clean end of a body.
- **Certificates have two sources.** `CertStore` layers `tls` files (replaced per reload) over managed ACME
  certificates (replaced by `caph-acme/src/manager.rs` when one is issued); neither swap clobbers the other.
- **An issued certificate is checked before it is stored or served**: it parses, names every requested
  identifier, and matches the key we generated (`protocol.rs::check_issued`). Stored ones are re-checked on
  load, and live under a per-CA directory so a staging certificate is never served in production.
- **Static files are contained by the file opened, not by a path string**: after `open`, the real path from
  `/proc/self/fd` must sit under the canonical root, so a symlink swapped in mid-request cannot escape it.
- **A compressed stream never sits in the encoder while we wait**: `pump.rs::pump` gives the upstream
  2 ms (`COALESCE`) to continue a burst, then flushes the encoder (gzip/deflate sync flush, a zstd block, a
  byte-aligned Brotli meta-block) before blocking, and never writes a zero-size chunk (it would end the
  body). This relies on `BodySource::fill` being cancellation-safe.
- **Large plain bodies never enter user space.** A `Content-Length` body of 64 KiB or more, not re-encoded,
  to a plain HTTP/1.x client is spliced upstream socket → pipe → client socket (`caph-proxy/src/splice.rs`).
  The pipe is filled only when empty and drained only while it holds bytes, so a blocked splice always means
  the socket (never the pipe) is not ready and tokio's readiness stays exact. Bytes that came with the
  upstream's head go first through the normal write, joined to the response head.
- **The admin API listens on a Unix socket only.**
- **DNS-01 never flaps.** An exact name moves onto its base's wildcard as soon as the base is ready, and back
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

## Concurrency model

- **Thread-per-core workers** (`caph-proxy/src/workers.rs`): one thread per core, each with a single-threaded
  tokio runtime and its own `SO_REUSEPORT` socket per port (`listeners.rs`). The kernel spreads new connections
  over them; a connection, its HTTP/2 streams and its pooled upstream connections (`upstream.rs` keeps the idle
  pool per worker) stay on one thread, so no request wakes another thread. A plain bind precedes the reuseport
  group, so a port another process already listens on fails loudly instead of being shared. Control work (ACME,
  admin socket, watchdog, upstream refresh) and QUIC run on the main multi-thread runtime.
- Active connections each have a task. After each response a plain HTTP/1.x keep-alive connection
  stays active for a quiet window that follows its rhythm (`server.rs::quiet_window`): 10 ms for a new
  connection or a pipelined head, three times its last pause for pauses up to 1 s, so a steady client never
  pays a park and a wake per request; a slower one parks at once. The window only sheds the task: bytes
  ready when the task runs are served however late the poll, and a wait still pending at the boundary
  parks, never closes (`conn.rs::read_head_park`). A parked socket holds no task. Each worker has one
  registry (`idle.rs`), used only at idle transitions, never on the request hot path:
  - warm (`idle_warm.rs`): a connection whose last pause was under 5 s keeps its Tokio registration and
    a small waker, so its next request costs no system call beyond an active connection's. After 5 s of
    quiet it cools into the cold tier; it parks warm only when its idle deadline is further away than that.
  - cold: the registry's own epoll (level-triggered, one-shot, token = dense slot index). A slot holds the
    socket, admission guard, port and a millisecond deadline; the peer address is recovered from the
    socket. An indexed deadline heap handles timeout changes after reload and inspects only its root. A
    socket parked before keeps its disarmed registration and is re-armed (EPOLL_CTL_MOD). On readiness the
    registry reads the request itself and starts a new active task.
  The registry task sleeps until the earliest cold deadline or warm cooling, and beats at least every
  supervision tick. Shutdown and binary upgrade close parked sockets promptly (RFC 9112 section 9.6);
  active requests still drain. TLS, HTTP/2 and tunnels do not park. `struct epoll_event` is packed only
  on x86-64 (16 bytes on aarch64); `caph-sys` follows the kernel ABI per architecture.
- Upstream host names are resolved by a background task; the request path never calls the resolver.
- Long-lived tasks (accept loops, QUIC endpoints, the ACME manager, the `acme_dns` listener and readiness
  probe, upstream refresh, allocator reclaim, the admin socket, the watchdog) run under `supervise`: a panic restarts them with backoff on the same bound socket or
  shared state, each beats a heartbeat, and the watchdog marks silent ones stuck and stops feeding
  systemd's watchdog. Per-connection tasks are plain spawns: one bad request only loses itself.
- One ACME task (`Manager::run`) issues and renews certificates one unit at a time, and between
  issuances fetches renewal information (RFC 9773) for each certificate when it is due. A per-name file lock
  (`File::try_lock`) keeps two Caph processes sharing `storage` from issuing the same certificate twice.

After a burst reaches at least 128 admitted connections and falls to one eighth
or less for 30 seconds, `caph/src/memory.rs` asks GNU libc to return whole
free heap pages with `caph-sys/src/memory.rs::trim_allocator`. Polls are five
seconds apart and trims at least a minute apart; each trim forgets the old peak.
The libc call runs on a blocking thread under a supervised `memory reclaim`
task, with no request locks. It never frees live buffers, cache entries or pooled
connections and cannot promise a return to the startup RSS: fragmentation and
live state still occupy memory. On non-GNU Linux targets the call does nothing.
Before starting threads the process disables transparent huge pages with
`prctl(PR_SET_THP_DISABLE)`. On a host set to `always`, sparse live buffers can
otherwise keep or re-promote huge regions despite freeing and trimming their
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
Caphfile fuzz target covers this parser, with preferred-syntax corpus seeds.

## Adding a Caphfile directive

`import-caddy` keeps Caddy's input language and emits preferred Caphfile names
and comma-separated app lists. Translation and evaluation order are owned by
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
