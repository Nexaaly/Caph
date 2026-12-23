# Caphfile reference

The Caphfile is Caph's configuration: one block per website.
Start with [Use Caph](getting-started.md) for short examples and plain explanations.
[Write your Caphfile](configuration.md) shows complete file layouts and how
to apply changes.
`caph check` validates it and points at the exact line and column of any
mistake, with a suggestion when you misspell a name.

```
{
    # global options (optional, must come first)
}

example.com {
    # directives for this site
}
```

The common instructions are:

| Instruction | Meaning |
| --- | --- |
| `reverseProxy localhost:9000` | Send requests to your app. |
| `serveFiles /srv/my-website` | Serve website files from this folder. |
| `reply "Hello"` | Answer with a message. |
| `rateLimit /api/* 60/m` | Limit how often each visitor may request matching paths. |
| `compress` | Make suitable responses smaller. |
| `redirect https://example.com{uri}` | Send the visitor to another address. |

In an app list, use commas: `reverseProxy localhost:9000, localhost:9001`.
Spaces after commas are optional. Empty entries and a comma after the last
address are errors. Existing space-separated lists also work.

## Site addresses

| Address | Meaning |
| --- | --- |
| `example.com` | HTTPS on port 443 with an automatic certificate |
| `http://example.com` | Plain HTTP on port 80 |
| `https://example.com:8443` | HTTPS on a chosen port |
| `*.example.com` | Any single label under `example.com` (`a.example.com`, not `a.b.example.com`) |
| `:8080` | Plain HTTP on port 8080 for every host name |

Several addresses may share one block: `a.com, b.com {` or `a.com b.com {`.
Exact names win over wildcards; the longest wildcard wins among wildcards.

Every port listens on all interfaces, IPv4 and IPv6. A site address with an
IP, such as `http://127.0.0.1:8080`, only selects the site by the request's
`Host`; it does not keep the port private, so `caph check` warns about it.
Firewall the port if it must stay local.

Every HTTPS host also answers on the HTTP port with a `308` redirect to the
same URL over HTTPS, unless a site defines that host on the HTTP port itself.
A port serves either TLS or plain HTTP, never both.

HTTPS ports speak HTTP/2 and HTTP/1.1, chosen by the client during the TLS
handshake (ALPN), and HTTP/3 over QUIC on the same port number over UDP;
there is nothing to configure. Responses over TCP carry
`Alt-Svc: h3=":443"; ma=86400` so browsers switch to HTTP/3 on their own.
Open the UDP port in the firewall too; if it cannot be bound, HTTP/3 is off
and a warning is logged. Every directive behaves the same on all three.
Plain HTTP ports speak HTTP/1.1 only (no cleartext HTTP/2).

## Routing rule

Inside a site, directives that answer requests (`reverseProxy`, `serveFiles`,
`module`, `reply`, `redirect`) and `rewrite` are tried **in the order written**. The first one
whose paths match answers; `rewrite` changes the path and routing continues
with the next line. No match gives 404. `rateLimit` rules run on the canonical
path before routing, and run again after any `rewrite` that moves the request
onto a different rule.

Paths are matched against the canonical path: percent decoded once, dot
segments resolved, repeated slashes collapsed, case insensitive, and unencoded
path parameters (`;x` in a segment) ignored, as Java servers ignore them: so
`/admin;jsessionid=1/secret` meets the rules for `/admin/*`, while percent
encoded `%3B` stays literal in both routing and forwarding. Encoded slashes
(`%2F`), backslashes (`%5C`), question marks (`%3F`), hashes (`%23`), and
control bytes, paths that climb above `/`, and dot or empty segments carrying
parameters (`/..;/`, `/;x/`) are rejected with 400 before routing. Upstreams
receive the canonical path with every octet the client percent encoded still
encoded (`%3B` stays `%3B`), except letters, digits and `-._~`.

Path patterns: `/exact`, `/prefix/*` (matches `/prefix/` and below, but not
`/prefix`), and `*.suffix`. A directive without patterns matches every path.
`caph check` warns about a route that can never run because an earlier
one handles every path it matches (with no `rewrite` in between), such as
`reply /api/users` after `reverseProxy /api/* ...`.

## Directives

### reverseProxy

```
reverseProxy [paths...] app-address, app-address... [{
    loadBalance roundRobin|random|first|leastBusy|adaptive|ipHash|uriHash
    loadBalance weighted 3 1         # one weight per upstream, in order
    loadBalance byHeader X-Tenant  # the same request header value goes to the same app
    retry <0-10>                 # extra upstreams to try when connecting fails (default: all of them)
    timeouts {
        connect 5s
        responseHeader 120s     # until the response head arrives
        idle 300s                # longest pause while streaming either body
        keepAlive 30s            # idle time of pooled upstream connections
    }
    requestHeader Name value     # set a request header (+Name adds, -Name removes)
    responseHeader Name value    # set a response header
    tlsServerName api.internal # https:// upstreams: name to ask for and verify (default: the host)
    tlsCa /etc/caph/ca.pem  # https:// upstreams: CAs to trust instead of the system roots
    transport http1|http2        # HTTP version to every upstream (h2c:// and h2c+unix: imply http2)
    healthCheck /healthz [{       # actively check each app (off by default)
        interval 5s              # between probes (at least 100ms)
        timeout 2s                # per probe, connect included (at most interval)
        expect 2xx 3xx           # statuses that pass: codes like 200 or classes like 2xx (default 2xx 3xx)
        passes 2                 # passes in a row that bring a failed upstream back
        fails 3                  # failures in a row that take a healthy upstream out
        host api.internal        # Host of the probe (default: host:port for TCP, localhost for Unix sockets)
    }]
}]
```

Balancing policies (default `roundRobin`):

- `leastBusy`: fewest requests in flight, ties rotating.
- `weighted`: nginx's smooth weighted round robin: weights 5 1 1 send
  `a a b a c a a`, never five in a row to one upstream.
- `adaptive`: two random upstreams, the one with the lower moving average of
  time to the response head times requests in flight (Finagle's "peak
  EWMA"). A slow or overloaded upstream loses traffic within a few requests,
  with no probing; a stall counts at once, recovery over about 10 s.
- `ipHash`, `uriHash`, `byHeader <name>`: the same client address (IPv6 by
  /64), path and query, or header value goes to the same upstream, using
  rendezvous hashing: when an upstream is added, removed or down, only its
  own share moves. Behind a trusted proxy the address is the proxy's. A
  request without the header is spread round robin.

Failover is on by default: when connecting to an upstream fails, the request
tries the others (nothing was sent yet, so this is safe for any method).

Every upstream also has a circuit breaker fed by real traffic. It opens after
3 connect failures in a row, or 5 gateway failures in a row: the upstream
answered 502, 503 or 504, gave no response head within `responseHeader`, or
closed or broke the protocol before one. Open means the upstream is skipped
for 10 s, doubling per reopening up to 60 s. When the window ends the next
request that picks it is the probe: a success closes the breaker, one more
failure reopens it at once. A request that failed after reaching an upstream
is not retried elsewhere (the upstream may have acted on it); its response,
the upstream's own 503 included, goes to the client as it is.

`healthCheck /path` adds active checks: every `interval` each upstream gets
`GET /path` over a fresh connection (TLS for `https://`), and after `fails`
failures in a row (a status outside `expect`, a timeout, a refused connect)
it leaves the route's rotation until `passes` probes in a row pass. A new
check starts healthy, but its first failure takes the upstream out at once,
so a dead upstream is noticed within one probe of a start or reload. The
verdict belongs to the upstream *and* the check: two routes that check one
upstream on different paths each keep their own, and a reload that keeps a
route's check keeps its state.

If every upstream of a route is out (breaker open or checks failing) they
are still tried: a request that fails fast is no better than one that might
succeed. `caph status` lists each upstream's in-flight requests,
consecutive connect and gateway failures and remaining skip time, and under
`health_checks` each check's state, last probe time, and status or error.

Upstreams are `host:port`, `[v6]:port`, `http://host[:port]`,
`https://host[:port]` (port 443 by default), `h2c://host[:port]`
(cleartext HTTP/2), `unix:/run/app.sock`, `unix:///run/app.sock`, or
`h2c+unix:/run/grpc.sock` (`h2c+unix:///run/grpc.sock` is also accepted).
Host names are resolved in the background every 30 seconds, never per request;
Unix sockets skip DNS lookup completely.

Unix domain socket upstreams support HTTP/1.1, cleartext HTTP/2 (`h2c+unix:`
or `unix:` with `transport http2`), WebSocket upgrades (over HTTP/1.1),
connection pooling, load balancing, mixed TCP and Unix pools sharing one
`transport`, circuit breakers, and active `healthCheck` probes:

```
app.example.com {
    reverseProxy unix:/run/app.sock
}

grpc.example.com {
    reverseProxy h2c+unix:/run/grpc.sock
}
```

Unix socket paths are validated strictly when the Caphfile loads:

- The path must be an absolute filesystem path starting with `/`, at most 107
  bytes long (the Linux `sockaddr_un.sun_path` limit). Quote paths containing
  spaces (`"unix:/run/my app.sock"`).
- Relative paths (`unix:app.sock`), abstract namespace sockets (`unix:@app`),
  authority hosts (`unix://localhost/run/app.sock`), ambiguous leading slashes
  (`unix:////run/app.sock`), trailing slashes (`unix:/run/`), `..` path
  segments, and NUL or ASCII control bytes are rejected.
- TLS is not supported on Unix sockets (`https+unix:`, `tls+unix:`,
  `unix+https:`, `unix+tls:`, and `tlsCa` or `tlsServerName` without an
  `https://` upstream are rejected).
- `caph check` does not require the socket file to exist yet. At runtime, a
  missing or refused socket answers 502 with `Proxy-Status`
  (`destination_unavailable` or `connection_refused`) without exposing the
  filesystem path. Active `healthCheck` probes send `Host: localhost` (or
  `:authority: localhost` over HTTP/2) unless `host` is set explicitly. Large
  responses from Unix sockets use the buffered copy path instead of
  `splice(2)`.

Upstreams are spoken to over HTTP/1.1 unless the route says HTTP/2:
`h2c://` or `h2c+unix:` upstreams (HTTP/2 with prior knowledge, as gRPC
servers without TLS expect), or `transport http2` for all of a route's
upstreams (including `unix:/run/grpc.sock` with `transport http2`; over TLS
the upstream must agree to ALPN `h2`). One route speaks one version to all its
upstreams. HTTP/2 is what gRPC needs:

```
grpc.example.com {
    reverseProxy h2c://127.0.0.1:50051
}
```

Requests to an HTTP/2 upstream share a few pooled connections, many at a
time. When the client speaks HTTP/2 or HTTP/3, request and response bodies
flow at once, so gRPC client, server and bidirectional streaming work, with
trailers (`grpc-status`) and trailers-only errors passed through. Checked
with gRPC's own interoperability suite over both `h2c://` and TLS. A request
the upstream refused unprocessed (REFUSED_STREAM, or cut off by its GOAWAY)
is retried once when it had no body. `healthCheck` checks of an HTTP/2 upstream
use HTTP/2 too. WebSocket upgrades need an HTTP/1.1 upstream (502
`http_upgrade_failed` otherwise).

An `https://` upstream's certificate is always verified: against the system
roots, or the CAs in `tlsCa` (for an internal CA), for the upstream's host or
`tlsServerName` (for an upstream addressed by IP). There is no option to
skip verification. A CA file that cannot be read fails `caph check` and
the reload. A handshake failure answers 502 with `Proxy-Status` error
`tls_certificate_error`, `tls_alert_received` or `tls_protocol_error`, and
counts as a connect failure for the circuit breaker. TLS connections are pooled like plain
ones. Large bodies are spliced only between plain sockets, so an `https://`
upstream's responses go through the usual copy.

Forwarded requests get `X-Forwarded-For` (overwritten with the client address
unless the peer is in `trustedProxies`), `X-Forwarded-Proto`,
`X-Forwarded-Host` and `Via`. From a peer not in `trustedProxies`, other
fields claiming the client's address or scheme (`Forwarded`, `X-Real-IP`,
`True-Client-IP`, `X-Forwarded-Ssl`, `X-Forwarded-Port`, ...) are dropped,
so applications that trust them cannot be fooled. Field names containing `_`
and the `Proxy` field are never forwarded (they collide in CGI/WSGI
environments; httpoxy). The client's `Host` is forwarded as is; `header_up
Host name` replaces it. Header rules cannot set `Content-Length`,
`Transfer-Encoding` or connection fields: Caph writes those itself.
WebSocket upgrades are tunnelled; `h2c` upgrades are dropped. Failures answer
502 or 504 with a `Proxy-Status` field naming the cause (RFC 9209). A request
the client cancels (HTTP/2 or HTTP/3) stops at once and is logged as 499.

WebSocket tunnels pass the Autobahn testsuite exactly as a direct connection
does. Browsers can also open WebSockets inside their HTTP/2 or HTTP/3
connection (RFC 8441, RFC 9220): Caph advertises it and bridges each one
to the upstream as an ordinary HTTP/1.1 upgrade, making and checking the
`Sec-WebSocket-Key` itself (an upstream answering with the wrong
`Sec-WebSocket-Accept` gets 502). A WebSocket tunnel closes after `idle`
(default 300 s) with no traffic either way; applications should send pings.
An upstream's own `Alt-Svc` is not relayed: Caph advertises its own
HTTP/3. For HSTS, add `responseHeader Strict-Transport-Security "max-age=31536000"`
to the HTTPS site. `0.0.0.0` and `[::]` are refused as upstreams.

### serveFiles

```
serveFiles [paths...] <root> [{
    tryFiles {path} {path}.html {path}/index.html   # first existing candidate wins
    indexFiles index.html                         # served for directories (default)
}]
```

Serves static files from `root`, an absolute directory that may be a symlink
(a deploy can flip `current` to a new release). The last argument is always
the root; any before it are path patterns.

- `tryFiles` works like Caddy's `try_files`: each candidate replaces `{path}` with
  the request path, a candidate ending in `/` matches a directory and any
  other a file, and the first match is served. With the line above,
  `/pricing` serves `pricing.html` or `pricing/index.html`.
- Without `tryFiles`, a directory requested without its trailing slash gets a 308
  to add it, and a file requested with one gets a 308 to remove it, as Caddy
  does. Directories are never listed.
- Symlinks inside the root are followed, but a file whose real location is
  outside the root is never served.
- Dotfiles and hidden directories (any path segment starting with `.`, such as
  `.git`, `.env`, `.htpasswd`, or `.htaccess`) are refused with 404 by default,
  both in the request path and after resolving symlinks. The only exception is
  the top level `/.well-known/` directory (RFC 8615), so ACME challenges and
  well known files like `/.well-known/security.txt` stay reachable. Overlong
  filename segments also answer 404 rather than 500.
- Responses carry `ETag`, `Last-Modified` and `Accept-Ranges`, and answer
  `If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`,
  `If-Range` and single byte ranges (RFC 9110). A request for several ranges
  gets the whole file. Only GET and HEAD are allowed (405 otherwise).
- Content types come from the file extension; unknown ones are served as
  `application/octet-stream`, never sniffed.
- Ready packed sidecar files (`.zst`, `.br`, and `.gz` next to the original
  file, such as `app.js.br` beside `app.js`) are served automatically when the
  client accepts that encoding in `Accept-Encoding`, the sidecar is a non empty
  regular file, and the sidecar is not older than the original file. Symlink
  loops (`ELOOP`), special files (`ENXIO`), non regular files, and empty
  sidecars fall back to the original file instead of failing the request.
  Responses keep the original file's `Content-Type`, add `Content-Encoding` and
  `Vary: Accept-Encoding`, derive a 128 bit variant specific `ETag` and
  `Last-Modified` from the full `FileIdentity` (`dev`, `ino`, `len`, `mtime`,
  `ctime`) of both the original file and the sidecar, and enforce the same
  `caph-files` root containment and dotfile checks as regular files. When
  `compress` is enabled without a matching sidecar, `HEAD` and `GET` negotiate
  the same dynamic encoding and strong `ETag` while omitting `Content-Length`.
  Sidecars are skipped when serving a `206` byte range or when the original file
  already ends in `.zst`, `.br`, or `.gz`.
- Direct small files and sidecars up to 512 KiB (excluding `tryFiles` fallback
  rewrites) are cached lazily per thread under a bounded payload and metadata
  residency target that clears lazily on each thread's next lookup after a
  config reload. Cached entries revalidate `(dev, ino, len, mtime, ctime)`
  against disk after 1 second under a bounded 250 ms revalidation lease, serving
  stale hits for at most 2 seconds while a revalidation is in progress and
  invalidating fail closed on deletions, redirects, concurrent edits, or disk
  errors. Because strong `ETag` values incorporate local file identity (`dev`,
  `ino`, `len`, `mtime`, `ctime`), redeploys, metadata changes, or separate
  hosts produce distinct tags even for identical bytes; on older kernels with
  coarse timestamp ticks, rapid equal length in place overwrites inside one
  tick can share timestamps. Concurrent edits detected by a post read `fstat`
  mismatch during buffered reads (up to 512 KiB for direct files and sidecars,
  and up to 1 MiB for buffered dynamic compression) retry up to 3 times before
  failing closed without caching stale metadata. Larger streamed files and cold
  `206` range slices stream straight from disk after metadata selection, and
  cached HTTP/1.1 bodies over 256 KiB enforce the idle timeout per 256 KiB
  chunk. In flight responses and streaming reads hold memory outside the cached
  residency target until they finish. When `accessLog off` is set and the site
  uses static `responseHeader` values without `rateLimit`, cached static `GET`
  and `HEAD` hits take preformatted HTTP/1.1 and inline HTTP/2 fast paths;
  inline HTTP/2 responses use stateless HPACK without dynamic header indexing
  to save per request encoding CPU (roughly 60 bytes larger on typical
  responses).

### module

```
module [paths...] <name>
```

Delegates matching requests to a named handler registered in the server binary.
Any leading arguments are path patterns (`/exact`, `/prefix/*`, `*.suffix`),
and the last argument is the module identifier. Omit path patterns to match
every path on the site.

The module name must be non empty and use only ASCII letters, digits,
underscores, or hyphens (`[A-Za-z0-9_-]+`). `module` takes no block body and
runs in normal file order alongside `reverseProxy`, `serveFiles`, `reply`,
`redirect`, and `rewrite`. Site rules such as `rateLimit`, `responseHeader`,
and `compress` apply to module routes just like other routes.

### reply

```
reply [paths...] <status> ["body"]
reply [paths...] "body" [status]
```

The body may use placeholders (`reply "hello {host}"`). Braces that are not
a known placeholder stay as written, so a JSON body needs no escaping beyond
the quotes: `reply /health "{\"ok\":true}"`.

### redirect

```
redirect [paths...] <target> [permanent|temporary|<3xx code>]
```

Default status 302. The target may use placeholders.

### rewrite

```
rewrite [paths...] <new-path>
```

Changes the path and continues routing. The original query string is kept
unless the new path has its own.

### compress

```
compress [zstd] [br] [gzip] [deflate] [{
    minimumSize 512     # bytes; smaller responses with a known length stay as they are
}]
```

Compresses the site's responses (files, `reply` bodies and proxied
responses) for clients that accept it. The codings listed are the ones
offered, most preferred first; `compress` alone offers zstd and gzip, in that order. For each request the client's `Accept-Encoding` weights decide, and
ties go to the order listed: with `compress zstd br gzip`, a browser sending
`gzip, deflate, br, zstd` gets zstd, and `zstd;q=0.5, gzip` gets gzip. A `*`
in `Accept-Encoding` stands for any listed coding the client did not name,
and `q=0` refuses. All four encoders are Caph's own: zstd (RFC 8878, the
window kept within RFC 9659's 8 MB), Brotli (RFC 7932, without the static
dictionary), gzip, and `deflate`, which is zlib-wrapped as RFC 9110 requires.

Compressed: text, HTML, CSS, JavaScript, JSON, XML, SVG, WebAssembly and
uncompressed fonts. Left alone: images, video, archives, woff/woff2, responses
already encoded or marked `Cache-Control: no-transform`, HEAD requests, partial
(206) responses and HTTP/1.0 clients.

Compressed responses get `Content-Encoding` and an ETag ending in `-<coding>`
(`"abc-zstd"`); every compressible response carries `Vary: Accept-Encoding`,
so caches keep the forms apart. When a client revalidates a proxied response
with such an ETag, the suffix is removed before the request goes upstream, so
the origin still recognizes its own validator. Files up to 1 MiB are
compressed whole and keep a `Content-Length`; larger files and proxied bodies
stream chunked. A streamed response is flushed when the upstream pauses for
more than 2 ms, so server-sent events are never held back while the reads of
one burst still share a compressed block.

### cache

```
cache [size] [{
    maxEntrySize <size>       # the largest response stored; default a sixteenth of the size
}]
```

Keeps the site's proxied responses in memory and answers from there, as
RFC 9111 allows a shared cache to: only what the origin marks cacheable
(`Cache-Control: max-age`, `s-maxage`, `public`, `Expires`, or a status that
is cacheable by default with a `Last-Modified`) is stored, so turning it on
never stores a response the origin did not allow. `cache` alone keeps up to
64 MiB. Sizes take bytes or a unit: `KB`, `MB`, `GB` are powers of 1000,
`KiB`, `MiB`, `GiB` powers of 1024.

Never stored or shared: responses marked `private` or `no-store`, responses
with `Set-Cookie`, answers to requests with `Authorization` unless the origin
marked them `public`, `s-maxage` or `must-revalidate`, and (stricter than RFC
9111, like Varnish) answers to requests with `Cookie` unless marked `public`
or `s-maxage`: a page personalised by a session cookie stays personal even
when its origin forgot `private`. Range requests and WebSocket upgrades pass
through. HTTP/1.1 and HTTP/2 upstreams (`transport http2`) are cached alike.

A response is stored while it is relayed; many requests for the same missing
resource wait for that one fetch instead of each asking the origin. A stale
response is revalidated with its `ETag` or `Last-Modified`, and a 304 from
the origin refreshes it. Within `stale-while-revalidate` (RFC 5861) the
stale response answers at once and one background request refreshes it, so
clients never wait for the origin; with `stale-if-error` a stored response
answers when the origin fails or returns 500, 502, 503 or 504. A successful
POST, PUT, DELETE or PATCH removes the stored response for its URL (and a
same-host `Location`/`Content-Location`). Responses from the cache carry `Age`
and `Cache-Status: Caph; hit; ttl=<seconds>` (RFC 9211); forwarded ones
`Cache-Status: Caph; fwd=uri-miss` or `fwd=stale`. Compression (`compress`)
applies to stored responses per client, so one stored copy serves every
coding. Stored responses survive a reload while the site's address and
`cache` settings stay the same; `caph status` shows each cache's
entries, bytes, hits and misses.

### rateLimit

```
rateLimit [paths...] <count>/<period> [{
    burst <count>
}]
```

Limits how often each visitor may request matching paths on the site. A site
may declare several `rateLimit` rules, combining narrow limits on sensitive
endpoints with a broader site default:

```
example.com {
    rateLimit /api/login 5/m {
        burst 5
    }
    rateLimit /api/* 60/m {
        burst 20
    }
    rateLimit 300/m
    reverseProxy 127.0.0.1:8080
}
```

- **Rate and burst:** `<count>` is a whole number from 1 to 10000000.
  `<period>` accepts `s` (1s), `m` (60s), `h` (3600s), or any duration from
  `1ms` to `24h` (such as `500ms`, `10s`, `5m`, or `1h`), with sustained rate
  capped at 1 request per nanosecond. `burst` is a whole number from 1 to
  10000000 and defaults to `<count>` when omitted, with the total burst window
  bounded to 365 days.
- **Matching order and rewrites:** rules use the same canonical path patterns
  as routes (`/exact`, `/prefix/*`, `*.suffix`, or omitted for every path on
  the site). Rules are tried **in file order**, and the **first matching rule**
  governs the request. Exact patterns match literally: `rateLimit /login 5/m`
  matches `/login` and not `/login/`, so list `/login /login/` if your backend
  treats both the same. Rules run before routing and are checked again after
  any `rewrite` that moves the request onto a different rule, so a rewrite
  cannot bypass a tighter limit. `caph check` warns when an earlier `rateLimit`
  rule shadows every path of a later one. ACME HTTP-01 challenges
  (`/.well-known/acme-challenge/...`), `OPTIONS *`, and malformed requests
  finish before rate limiting.
- **Visitor identity:** HTTP/1.1, HTTP/2, and HTTP/3 share one limiter per
  rule. Visitors are keyed by IPv4 `/32` address (IPv4 mapped IPv6 addresses
  canonicalize to IPv4) or IPv6 `/64` prefix so rotating addresses inside one
  `/64` allocation cannot multiply quota. For direct peers not listed in
  `trustedProxies`, Caph always keys on the peer socket address and ignores
  `X-Forwarded-For` completely. For peers in `trustedProxies`, Caph walks
  `X-Forwarded-For` right to left, skipping trusted proxy hops and stopping at
  the rightmost untrusted client address; any empty or malformed entry fails
  closed and discards everything to its left.
- **Responses, memory, and reloads:** Caph enforces limits with an exact
  integer nanosecond GCRA in fixed memory (32,768 visitor slots per rule across
  64 shards; refilled entries are reclaimed first and active heavy abusers stay
  pinned under IP spray floods). Limited requests receive `429 Too Many
  Requests` (RFC 6585 section 4) with `Retry-After` in whole seconds (at least
  1, RFC 9110 section 10.2.3) and no `Proxy-Status` header. Rejected requests
  do not extend a visitor's lockout, appear as status 429 in access logs, and
  never trigger server error alerts. Live visitor buckets survive `caph reload`
  while a rule's site, path patterns, count, period, and burst stay unchanged.
  `caph status` reports every active rule under `rate_limits`. The legacy
  spelling `rate_limit` remains accepted.

### responseHeader

```
responseHeader Name value
responseHeader +Name value      # add another field
responseHeader -Name            # remove
responseHeader ?Name value      # only when the response has none (the upstream's own wins)
responseHeader {
    Name value
    -Other
}
```

Applies to every response the site sends. A site rule wins over a proxy's
`responseHeader` rule for the same field.

### hsts

Every site served only over HTTPS sends `Strict-Transport-Security:
max-age=31536000` (RFC 6797), so a browser that has been there once goes
straight to HTTPS for a year instead of first making a plain request that
could be intercepted. Nothing to configure, and it is careful:

- It is never sent over plain HTTP (RFC 6797 section 7.2): a site that also
  has an `http://` address gets none, and neither do the HTTP-to-HTTPS
  redirects.
- It covers the site's own names only. `includeSubDomains` and `preload`
  commit every subdomain for a long time, so they stay a deliberate choice:
  `responseHeader Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"`.
- An upstream's own `Strict-Transport-Security` wins, and any `responseHeader` rule
  for the field replaces the default.
- `localhost` sites get none, so a local certificate cannot pin a
  developer's browser to HTTPS.

`hsts off` turns it off for a site.

### tls

```
tls <certificate.pem> <key.pem> [fallback]
```

Serves the site's HTTPS names with a certificate chain (leaf first) and its
private key (PKCS #8, SEC1 or PKCS #1 PEM), instead of an automatic
certificate. Both are loaded and checked on start, on every reload and by
`caph check`, before anything is served: the key must match, the
certificate must name every host of the site (a wildcard site needs the
wildcard itself) and must not have expired. Any failure rejects the reload,
so the old config keeps running. Warnings (logged, in `check`, and in
`status` as `config.warnings`): a certificate not valid yet, one with less
than 14 days left, and a chain public clients would not verify against the
system's roots, usually a missing intermediate (use `fullchain.pem`, not
`cert.pem`; a private CA is expected to warn here).
Only valid in HTTPS sites. Needed for `localhost`, and for wildcard names
unless [`dnsValidation`](#dns-validation-dnsvalidation) is set. HTTPS sites on IP addresses are
refused by `caph check`: clients send no server name (SNI) for an IP
address (RFC 6066 section 3), so no handshake could pick a certificate.

While Caph runs, it also watches configured `tls` certificate and key files on
disk and reloads them automatically when an external tool replaces them, with
no manual reload and no dropped connections. Every automatic reload runs the
same checks before swapping certificates in; if a file on disk is unreadable,
incomplete, or invalid, Caph logs the problem and keeps serving the current
certificate until valid files are in place.

Clients are matched to a certificate by SNI: the exact name first, then a
wildcard covering one label. A handshake with a name no site holds a
certificate for is always refused. A handshake with no SNI is also refused by
default; add `fallback` after the key file to serve that site's certificate to
TLS clients that omit SNI. Downgraded retries carrying `TLS_FALLBACK_SCSV`
remain refused even when `fallback` is set. A request whose `Host` belongs to
a site with a different certificate than the one negotiated gets `421
Misdirected Request` (RFC 9110 section 15.5.20), so a browser reconnects
instead of reusing the wrong connection.

TLS 1.3 and 1.2 only, with the X25519MLKEM768 post-quantum key exchange
preferred, session tickets rotated automatically, and 0-RTT off.

Failed handshakes are counted in `caph status` under `anomalies` by
kind, for example `tls handshake: client sent alert BadCertificate` (clients
reject our certificate), `tls handshake: no certificate for the requested
name` (DNS points a name here that no site serves), or `tls handshake: timed
out`.

## Automatic HTTPS

An HTTPS site without a `tls` line gets its certificates from Let's Encrypt
over ACME (RFC 8555), one certificate per name, with nothing else to set up:

- Port 80 must reach Caph: the CA checks each name with an HTTP-01
  request to `/.well-known/acme-challenge/`, which Caph answers before any
  routing or redirect. The DNS name must point at this server. A config that
  gives the HTTP port to a TLS site cannot be validated and is refused;
  `httpPort` other than 80 is a warning (it only works behind a port
  mapping that forwards 80 to it).
- Certificates renew when the CA suggests (ACME Renewal Information, RFC
  9773): at a random time inside its renewal window, which Caph asks for
  after issuing, on start, and as often as the CA's `Retry-After` says. If the
  CA moves a window into the past, for example to replace certificates after
  an incident, renewal starts at once. A CA without renewal information, or
  one that cannot be reached, gets the fallback: two thirds of the way through
  the lifetime (day 60 of 90). A renewal tells the CA which certificate it
  replaces.
- A failed attempt retries after 1, 5 and 15 minutes, then hourly up to every
  6 hours, and never sooner than a CA rate limit asks.
- Accounts and certificates live in `storage` (default `$STATE_DIRECTORY`,
  which systemd sets for `StateDirectory=caph`, else `/var/lib/caph`),
  written atomically with mode 0600. Stored certificates are served
  immediately on start and on reload; nothing waits for the CA.
- Wildcard sites (`*.example.com`) need DNS validation: see
  [`dnsValidation`](#dns-validation-dnsvalidation), or give them a `tls` line.
  `caph check` lists every name that will get a certificate.
- HTTPS sites send HSTS (see [`hsts`](#hsts)).
- `caph renew NAME` renews the certificate serving NAME now (its
  domain's wildcard when that covers it), replacing the current one (after a
  leaked key, or when a CA asks by email); a failure retries with the usual
  backoff.
- `caph status` shows each certificate's expiry, planned renewal time
  (`renew_at`), and the CA's window (`renewal_window`) with its explanation
  link when the CA gives one. A name that keeps failing shows `failures` (in a
  row), `last_error` (when and the CA's reason) and `retry_at`. `certificates_at_risk` lists any served
  certificate (automatic or from a `tls` file) with less than a sixth of its
  lifetime, or a day, left: checked independently of renewal, so it catches
  a renewal that stopped for any reason.

The ACME account's URL is logged once when first learned, kept in `storage`,
and shown in `status` under `acme`, together with a CAA record value that
lets only this account issue for your names (RFC 8657), for example:

```
example.com.  CAA  0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123"
```

The CA's name in it comes from the CA's own directory. Such a record stops
anyone else, even with control of your web server's port 80 or DNS for a
moment, from getting a certificate for the name. Keep a backup of `storage`:
with the account key lost, issuance fails until the record is updated.

Try a new setup against `certificateAuthority letsEncryptStaging` first: staging has far
higher rate limits, and its certificates are untrusted, so nothing breaks if
the configuration is wrong. Switching the CA uses separate storage, so a
staging certificate is never served once you switch to production.

### DNS validation (`dnsValidation`)

With `dnsValidation`, Caph answers the CA's DNS question itself (DNS-01, RFC
8555 section 8.4) from a small zone delegated to this server. That gives
wildcard certificates, needs no port 80 for validation, and keeps no DNS
provider password on the server: after a one-time setup nothing in your DNS
changes again.

```
{
    dnsValidation acme.example.com          # the zone; its name server defaults to acme-ns.example.com
}
```

Once, at your domain's DNS host:

```
acme.example.com.     NS  acme-ns.example.com.
acme-ns.example.com.  A   <this server's IPv4>
```

and once per domain, a signpost that never changes:

```
_acme-challenge.example.com.  CNAME  example.com.acme.example.com.
```

`caph check` prints exactly these records, checks each link (✓ or ✗),
says at which DNS host each record goes (from the zone's SOA), and warns when
a CAA record would stop the CA from issuing the wildcard (RFC 8659, including
`accounturi` and `validationmethods`, RFC 8657). The lookups take a few
seconds and never change its exit code; `--offline` skips them (the shipped
systemd unit does, so a start never waits on DNS). Port 53, UDP and TCP, must
reach Caph, and the zone must have no DS record: Caph does not sign
it, so validating resolvers would reject its answers.

Which domain needs the signpost, its **base**: `*.x` has base `x`; a name
whose parent is also a site (or has a `*.parent` site) has the parent as
base, so `example.com`, `www.example.com` and `app.example.com` share one
record at `example.com`; any other name is its own base.

Each base with names under it gets one certificate for `example.com` and
`*.example.com` (the base itself only when it is a site), validated over DNS.
The names it covers use it and order none of their own. Until a base's
signpost works, its names keep their own certificates over HTTP-01 and a
wildcard site waits: nothing is ordered for it. The running server checks
each base every 10 minutes until it is ready (a resolver may remember a
missing record that long), then every 6 hours. The result, with the broken
link and its fix, is logged and shown in `caph status` under `acme.dns`
and per certificate (`dns`, `method`, `dormant`). A base that becomes ready
moves its names to the wildcard at once; one that stops being ready moves
them back to their own certificates only late in the wildcard's life, so a
short DNS outage changes nothing.

```
dnsValidation acme.example.com nameServer ns1.example.net {
    port 5353                  # answer here instead of 53 (redirect 53 to it)
    listen 203.0.113.7         # answer on these addresses only (default: all)
    resolver 9.9.9.9           # for the readiness checks, optionally :port (default: /etc/resolv.conf)
    wildcard example.org       # a wildcard for this base even without a *.example.org site
}
```

The name server host must be outside the zone, so no glue record is needed.
Caph answers only the zone, with a one-second TTL, a per-client rate
limit and no recursion. If port 53 is taken (often by a local resolver) the
error is logged, shown in `status` as `acme.dns.listening`, and binding is
retried every 5 seconds.

Keep the signposts in place. If a base with many names stops being ready and
its wildcard nears expiry, every name orders its own certificate over HTTP,
and Let's Encrypt allows 300 new orders per account per 3 hours; the
readiness warnings and `certificates_at_risk` flag it well before then.

## import

```
import /etc/caph/sites/*.caph
```

Pulls site blocks in from other files, for example one file per customer.
It goes at the top level, outside any site. Relative paths are relative to the
importing file. `*` and `?` may appear in the file name (not in directories);
matches load in sorted order, and as in a shell `*` skips names starting with
a dot, so editor swap files stay out. A glob that matches nothing is fine; a
plain path that does not exist is an error. Imported files may hold sites and
further imports, but no global options.

## Placeholders

`{uri}` (path and query), `{path}`, `{query}`, `{host}`, `{scheme}`,
`{remoteHost}`. Environment variables: `{$NAME}` or `{$NAME:default}`; an
unset variable without a default is an error.

## Global options

```
{
    adminSocket /run/caph/admin.sock     # Unix socket for `caph reload` (never TCP)
    accessLog on                      # one JSON line per request (on|off, independent of the log level)
    httpPort 80
    httpsPort 443
    email ops@example.com              # ACME account contact, optional
    certificateAuthority letsEncrypt                # or letsEncryptStaging, or an https:// directory URL
    certificateAuthorityRoot /etc/ssl/private-ca.pem   # trust this CA bundle for the ACME server (private CAs)
    certificateProfile shortlived            # certificate profile the CA offers, e.g. 6-day certificates
    dnsValidation acme.example.com          # DNS validation and wildcards, see "DNS validation"
    storage /var/lib/caph          # ACME accounts and certificates
    alert https://ntfy.sh/<secret>     # where failures that need you are sent, see "Alerts"
    trustedProxies 10.0.0.0/8 ::1     # peers whose X-Forwarded-* are extended
    maxConnections auto               # client connections at once, every protocol (auto|N)
    maxConnectionsPerClient 512         # per IPv4 address or IPv6 /64 (N|off)
    timeouts {
        readHeader 10s                # slowloris and slow handshake defense
        idle 60s                       # keep-alive wait for the next request
        bodyIdle 60s                  # longest pause in a request body
        shutdownGrace 30s                      # shutdown drain time
        minBodyRate 1KiB/s            # minimum sustained client body rate (64B/s to 100MiB/s, or off)
    }
    http2 {
        altSvc header                 # header (default), frame (RFC 7838 ALTSVC on stream 0), or off
        contentLength always          # always (default) or minimal (omit redundant length on DATA responses)
    }
}
```

### Connection caps

One client opening connections until the process runs out of file
descriptors would take the server down for everyone, so every client
connection (HTTP/1.1, HTTP/2 or HTTP/3, including a TLS handshake in
progress) is admitted against two caps:

- `maxConnections`: all clients together. `auto` (the default) is half the
  open-file limit left after 256 reserved descriptors, since a proxied
  connection usually holds an upstream connection too. Caph raises its
  soft open-file limit to the hard one at start; under the shipped systemd
  unit (`LimitNOFILE=1048576`) `auto` is 524160. The effective values are
  logged at start and shown in `caph status` under `admission`.
- `maxConnectionsPerClient`: one client, keyed by IPv4 address or IPv6 /64 (a
  subscriber's usual allocation). The default of 512 leaves room for an
  office or carrier NAT on HTTP/2. Peers in `trustedProxies` are exempt,
  since every client behind them shares their address; they still count
  toward `maxConnections`.

A connection over a cap is closed at once, unread. Refusals are counted in
`caph status` (`admission.refused`, with the clients holding the most
connections in `admission.top_clients`) and reported at most once a second:
reaching `maxConnections` is logged as an error (the server is at capacity),
a client over its share at info. For HTTP/3 the per-client check waits until
the QUIC handshake proves the client's address, so forged Initial packets
cannot use up someone else's share; a connection over it is closed with
`H3_EXCESSIVE_LOAD`. Load tests from a single machine need
`maxConnectionsPerClient off`.

Each worker thread also bounds unfinished TLS handshakes in two stages at `256`
pending sockets (waiting for a complete `ClientHello` record) and `128` active
`rustls` handshakes. Both permits release as soon as the handshake finishes, so
established HTTPS connections hold zero TLS admission permits. When one worker
fills its pending limit, it forwards new TLS accepts to peer workers with free
capacity before pausing accepts. When `maxConnectionsPerClient` is enabled,
each IPv4 address or IPv6 `/64` is further limited per worker to `64` pending
TLS handshakes while calm (`32` once local pending occupancy reaches half
capacity, where incomplete `ClientHello` waits also tighten to `2s`) and `16`
concurrent active handshakes so one client or NAT burst cannot stall handshakes
for other clients. Peers in `trustedProxies` and configurations with
`maxConnectionsPerClient off` bypass these per client TLS shares while keeping
the per worker `256` pending and `128` active caps. Large offices or carrier
NAT gateways that routinely open more than `64` simultaneous TLS handshakes per
worker from one address can raise concurrency by adding their proxy to
`trustedProxies` or setting `maxConnectionsPerClient off`.

### Slow attack protection

Slow transport defenses are active by default with no configuration required:

- **Slowloris and slow handshakes (`readHeader`, default `10s`):** bounds brand
  new silent HTTP/1.1 sockets before their first request (instead of waiting
  `idle`), HTTP/1.1 request heads (returning `408 Request Timeout`), TLS
  handshakes, QUIC handshakes (as a hard wall clock deadline that QUIC `PING`
  frames cannot extend), HTTP/2 prefaces, initial `SETTINGS`, partial frames,
  and `CONTINUATION` blocks (closing with `GOAWAY` `ENHANCE_YOUR_CALM`), and
  HTTP/3 `HEADERS` frames (aborting with `H3_REQUEST_INCOMPLETE`, alongside a
  junk frame budget that closes floods with `H3_EXCESSIVE_LOAD`).
- **R.U.D.Y. and slow uploads (`minBodyRate`, default `1KiB/s`):** sets the
  minimum sustained client payload transfer rate across HTTP/1.1
  `Content-Length`, chunked bodies and chunk extensions, HTTP/2, and HTTP/3
  while Caph is actively blocked waiting for request body bytes. After a capped
  grace window (up to 5 seconds, scaled down when `bodyIdle` is under 10
  seconds), sustained drips below `minBodyRate` fail with `408 Request Timeout`
  (RFC 9110) and close the upstream cleanly without opening its circuit
  breaker. Because credit is capped at the grace window, sending an initial
  burst cannot bank extra stall time.
- **Slow Read without breaking streaming:** enforces the same `minBodyRate`
  when a client stalls reading proxied responses (both buffered and
  `splice(2)`), `serveFiles` responses, `cache` hits, HTTP/2 flow control
  (`WINDOW_UPDATE` drips close with `GOAWAY` `ENHANCE_YOUR_CALM`), and HTTP/3
  stream flow control (`MAX_DATA` stalls close with `H3_EXCESSIVE_LOAD`). Only
  time actively blocked on client backpressure counts: upstream think time,
  pauses between SSE or LLM streaming tokens, and quiet WebSocket connections
  incur zero charge and are never disconnected by `minBodyRate`. Valid settings
  are `64B/s` to `100MiB/s` (using byte units such as `256B/s`, `1KiB/s`,
  `4KB/s`, `1024/s`, `10MiB/s`) or `off` (use `off` only for deliberately idle
  long lived client streaming uploads; `readHeader`, `idle`, `bodyIdle`, and
  `TCP_USER_TIMEOUT` stay active). The legacy name `min_body_rate` remains
  accepted.
- **Linux TCP socket hardening:** Caph sets `TCP_USER_TIMEOUT` (`30s`, RFC
  5482) on listening and accepted client TCP sockets so Sockstress zero window
  stalls terminate in the kernel instead of lingering for minutes; idle keep
  alive sockets and paused SSE streams have no unacknowledged data in flight
  and are unaffected. Confirmed slow attack aborts close the TCP socket with
  `SO_LINGER(1, 0)` (an immediate `RST`) to reclaim kernel buffers and avoid
  `FIN-WAIT-1` orphans, while normal closes, idle expirations, graceful
  shutdowns, and connection cap refusals always close cleanly.

### Alerts

```
{
    alert https://ntfy.sh/caph-7f3kq9            # ntfy topic: push to phone and web, no account
    alert https://hooks.slack.com/services/T/B/x     # Slack incoming webhook
    alert https://discord.com/api/webhooks/1/x       # Discord webhook
    alert https://ops.example.com/hook json          # anything else: our JSON object
}
```

`alert` names one HTTPS endpoint (one line; a second replaces the first). The
format follows from the host (ntfy.sh, Slack and Discord are recognized,
anything else gets `json`) or from a second word: `ntfy`, `slack`, `discord`
or `json`. A self-hosted ntfy needs `ntfy` spelled out; its URL ends in the
topic, and a query such as ntfy's `?auth=` token stays on the request. The
URL is a secret (whoever knows a topic or webhook can read or post to it):
it must be `https://`, and logs and `status` show only its host.

What is sent:

- **Every failure that is ours**, the ones `caph status` lists with
  `blame: ours`: a panic, a background task that crashed or stopped
  answering, a served certificate close to expiry (less than a sixth of its
  lifetime or a day left, whatever the cause), `maxConnections` reached,
  and protocol errors the server itself caused. New failure kinds reported
  this way alert with no configuration.
- **An unclean exit**, once the server is back: the previous process ended
  without stopping (a crash, an out-of-memory kill, the systemd watchdog),
  or the machine restarted under it (a power cut). A clean stop, a restart
  and `caph upgrade` send nothing. The record of a running process is
  the file `running` in the `storage` directory.
- **Conditions, and their end**: an upstream failing its `healthCheck` check
  ("resolved" when it passes again), and a domain whose DNS validation
  worked and stopped working (see "DNS validation"). A condition is sent
  once it has held for a minute, so a backend still starting after a reboot,
  or a blip, stays quiet.

Each problem is sent once. If it happens again, a summary with the count
follows at most every six hours, so a flood is one message, not thousands.
Delivery retries with backoff (30 s, 2, 10, then every 30 minutes) and gives
up on a message after a day; an endpoint that rejects a message outright
(401, 403, 404: a wrong URL or token) loses that message, and
`caph status` shows the error under `alerts`, with counts of messages
sent, retried, rejected and dropped. The target is re-read after every
reload.

`caph alert-test` sends a test message through the running server and
prints the endpoint's answer, so a new target is proven before it is
needed. Alerts cannot report a server that is down or unreachable: pair them
with an external uptime check of the site itself.

## Operating

```
caph run [--config Caphfile]    # default ./Caphfile, then /etc/caph/Caphfile
caph check [--config Caphfile] [--offline]   # --offline: skip the DNS setup lookups
caph reload                     # or send SIGHUP
caph alert-test                 # send a test alert to the `alert` target
caph reverseProxy --listen 8080 --to localhost:3000
caph reverseProxy --listen 8080 --to unix:/run/app.sock
caph import-caddy Caddyfile > Caphfile   # translate a Caddyfile; notes go to stderr
```

`caph status` starts with `config`: the Caphfile's path, the generation
running and since when (`loaded_at`), each file it was read from (imports
included) with its SHA-256, `on_disk` (`unchanged`; `changed`, meaning a
reload would apply edits; or `invalid: <error>`, meaning a reload would be
refused), `last_reload` (when, and the new generation or the error that kept
the old config running) and the config's `warnings`.

`check` also prints `warning:` lines for things that load but are probably
wrong (for example automatic certificates with `httpPort` other than 80);
the same warnings are logged on start and on every reload.

`import-caddy` translates the common Caddyfile subset (`encode`, `root`,
`try_files`, `file_server`, `reverse_proxy`, `respond`, `redir`, `rewrite`,
`header`, `tls`, named path matchers, `handle`, snippets and `import`) and
emits routes in the order Caddy would evaluate them. Anything it cannot
translate faithfully is an error at the Caddyfile line, never a guess; what it
drops on purpose (Caddy's TCP admin endpoint, `log`, compression levels) is
listed as notes
and repeated as comments at the top of the output. Caddy Unix socket upstreams
(`unix//abs/path`, such as `unix//run/app.sock`) translate to `unix:/abs/path`;
relative and abstract socket paths are rejected.

A reload that fails validation, a certificate file that does not load, or a
new port that cannot be bound rejects the whole reload: the running config
and its ports keep serving unchanged. Open connections carry on through a
reload; a port that switches between HTTP and HTTPS keeps its socket. SIGTERM stops accepting connections and lets in-flight requests
finish for up to `timeouts.shutdownGrace`. `CAPH_LOG=error|warn|info|debug` sets
the log level. Access logs are JSON lines (`ts`, `remote`, `method`, `host`,
`path`, `proto`, `status`, `bytes`, `ms`, `site`, `upstream`, `ua`,
`referer`), switched with the `accessLog on|off` global option rather than
the log level. Query values are masked (`/reset?token=…`) because they often
carry secrets, and only the referring origin is kept.

## Existing Caphfiles

Existing names remain accepted. New examples and spelling suggestions use
the preferred names below. Aliases share the same settings: for example,
using both `compress` and `encode` in one site is a duplicate setting.

| Preferred name | Existing name |
| --- | --- |
| `reverseProxy` | `proxy` |
| `serveFiles` | `files` |
| `reply` | `respond` |
| `compress` | `encode` |
| `responseHeader` in a site | `header` |
| `rateLimit` | `rate_limit` |
| `loadBalance` | `balance` |
| `healthCheck` | `health` |
| `requestHeader` | `header_up` |
| `responseHeader` inside a reverse proxy | `header_down` |
| `timeouts` inside a reverse proxy | `timeout` |
| `roundRobin`, `leastBusy`, `adaptive` | `round_robin`, `least_conn`, `p2c_ewma` |
| `ipHash`, `uriHash`, `byHeader` | `ip_hash`, `uri_hash`, `header` as a balance method |
| `adminSocket`, `accessLog` | `admin`, `access_log` |
| `maxConnections`, `maxConnectionsPerClient` | `max_connections`, `max_connections_per_ip` |
| `httpPort`, `httpsPort`, `trustedProxies` | `http_port`, `https_port`, `trusted_proxies` |
| `readHeader`, `bodyIdle`, `shutdownGrace`, `minBodyRate` | `read_header`, `body_idle`, `grace`, `min_body_rate` |
| `altSvc`, `contentLength` inside `http2` | `alt_svc`, `content_length` |
| `responseHeader`, `keepAlive` in proxy timeouts | `response_header`, `keepalive` |
| `tlsServerName`, `tlsCa` | `tls_server_name`, `tls_ca` |
| `minimumSize`, `maxEntrySize` | `minimum_length`, `max_entry` |
| `tryFiles`, `indexFiles` | `try`, `index` |
| `certificateAuthority`, `certificateAuthorityRoot` | `acme_ca`, `acme_ca_root` |
| `certificateProfile`, `dnsValidation` | `acme_profile`, `acme_dns` |
| `letsEncrypt`, `letsEncryptStaging` | `letsencrypt`, `letsencrypt_staging` |
| `{remoteHost}` | `{remote_host}` |

For the CLI, `caph reverseProxy --listen 8080 --to localhost:9000` is
the preferred spelling. `caph proxy --from :8080 --to localhost:9000`
and `caph reverse-proxy` remain accepted.
