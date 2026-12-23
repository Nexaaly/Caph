//! The compiled configuration the proxy runs from. Immutable once built: a
//! reload compiles a new [`Config`] and swaps it in whole.

use std::{collections::HashMap, net::IpAddr, path::PathBuf, time::Duration};

use crate::{
    Pos,
    matcher::{PathMatcher, Template},
};

#[derive(Debug)]
pub struct Config {
    pub global: Global,
    pub sites: Vec<Site>,
    /// One per (port, TLS) combination the sites need, in port order.
    pub listeners: Vec<Listener>,
    /// Problems worth a look that do not stop the config from loading:
    /// printed by `caph check`, logged on start and reload.
    pub warnings: Vec<crate::ConfigError>,
    /// The files this config was compiled from, as read, so status can tell
    /// whether the files on disk still say the same.
    pub sources: Vec<Source>,
}

/// One file of a config: the main Caphfile or an imported one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub file: String,
    pub text: String,
}

impl Config {
    pub fn listener(&self, port: u16) -> Option<&Listener> {
        self.listeners.iter().find(|l| l.port == port)
    }
}

#[derive(Debug)]
pub struct Global {
    /// Unix socket for `caph reload` and status. Never a TCP port.
    pub admin: PathBuf,
    pub http_port: u16,
    pub https_port: u16,
    pub timeouts: ServerTimeouts,
    /// HTTP/2 response metadata policies (`http2 { ... }`).
    pub http2: Http2Config,
    /// Peers whose `X-Forwarded-*` headers we extend instead of overwriting.
    pub trusted_proxies: Vec<Cidr>,
    /// One JSON line per finished request (independent of the log level).
    pub access_log: bool,
    /// Client connections open at once, over every protocol and port.
    /// `None` (`auto`) derives it at runtime from the open-file limit.
    pub max_connections: Option<usize>,
    /// Client connections open at once from one client: an IPv4 address or
    /// an IPv6 /64. `None` is `off`. Trusted proxies are exempt.
    pub max_connections_per_ip: Option<u32>,
    /// ACME account contact. Optional: ACME works without it.
    pub email: Option<String>,
    pub acme: Acme,
    /// Where failures that need the operator are sent (`alert`).
    pub alert: Option<AlertTarget>,
}

/// An HTTPS endpoint that receives alerts, and the body it expects.
#[derive(Clone, PartialEq, Eq)]
pub struct AlertTarget {
    pub url: String,
    pub format: AlertFormat,
}

impl AlertTarget {
    /// Scheme and host only: a webhook's path or an ntfy topic is its
    /// secret, so logs and `status` never show it.
    pub fn redacted(&self) -> String {
        let rest = self.url.strip_prefix("https://").unwrap_or(&self.url);
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        format!("https://{host}/…")
    }
}

impl std::fmt::Debug for AlertTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertTarget")
            .field("url", &self.redacted())
            .field("format", &self.format)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertFormat {
    /// ntfy's JSON publishing (the topic is the URL's last segment).
    Ntfy,
    /// A Slack incoming webhook: `{"text": ...}`.
    Slack,
    /// A Discord webhook: `{"content": ...}`.
    Discord,
    /// Our own JSON object, for anything else.
    Json,
}

impl AlertFormat {
    pub fn name(self) -> &'static str {
        match self {
            AlertFormat::Ntfy => "ntfy",
            AlertFormat::Slack => "slack",
            AlertFormat::Discord => "discord",
            AlertFormat::Json => "json",
        }
    }
}

impl Global {
    /// Whether `peer` is a trusted proxy (`trusted_proxies`).
    #[inline]
    pub fn trusts(&self, peer: IpAddr) -> bool {
        if self.trusted_proxies.is_empty() {
            return false;
        }
        self.trusted_proxies.iter().any(|net| net.contains(peer))
    }
}

/// One client's share: generous for an office or carrier NAT on HTTP/2,
/// small next to the whole budget so one client cannot take it all.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: u32 = 512;

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// How automatic certificates are obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acme {
    /// ACME directory URL; Let's Encrypt unless `acme_ca` says otherwise.
    pub directory: String,
    /// PEM bundle to trust for the ACME server instead of the system roots.
    pub ca_root: Option<PathBuf>,
    /// Certificate profile to request, such as `shortlived`.
    pub profile: Option<String>,
    /// Where accounts and certificates live; `None` means `$STATE_DIRECTORY`
    /// or `/var/lib/caph`.
    pub storage: Option<PathBuf>,
    /// `acme_dns`: DNS-01 through a zone this server answers.
    pub dns: Option<AcmeDns>,
}

/// `acme_dns <zone> [ns <host>] { port listen resolver wildcard }`: DNS-01
/// validation (RFC 8555 section 8.4) through a zone delegated to this server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcmeDns {
    /// The delegated zone, like `acme.example.com`: each domain's TXT record
    /// is `<domain>.<zone>`.
    pub zone: String,
    /// The zone's name server host, outside the zone (no glue needed).
    pub ns: String,
    /// Where the zone is answered, over UDP and TCP.
    pub port: u16,
    /// Addresses to answer on; empty means every one.
    pub listen: Vec<std::net::IpAddr>,
    /// The resolver the readiness checks ask; `None` uses `/etc/resolv.conf`.
    pub resolver: Option<std::net::SocketAddr>,
    /// Domains that get a wildcard certificate even without a `*.x` site.
    pub wildcard: Vec<String>,
}

/// Default minimum sustained client body rate (`1 KiB/s`) during active read
/// or write stalls: catches 1 byte/s R.U.D.Y. and Slow Read drips while
/// allowing slow mobile links and never penalizing SSE or upstream think time.
pub const DEFAULT_MIN_BODY_RATE: u64 = 1024;
pub const MIN_CONFIGURABLE_BODY_RATE: u64 = 64;
pub const MAX_CONFIGURABLE_BODY_RATE: u64 = 100 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct ServerTimeouts {
    /// From the first byte of a request head to its end (slowloris defense).
    pub read_header: Duration,
    /// How long a keep-alive connection may wait for its next request.
    pub idle: Duration,
    /// Longest pause while receiving a request body.
    pub body_idle: Duration,
    /// How long in-flight requests get to finish on shutdown.
    pub grace: Duration,
    /// Minimum sustained client body transfer rate in bytes per second
    /// while blocked on the client (`None` is `off`).
    pub min_body_rate: Option<u64>,
}

impl Default for ServerTimeouts {
    fn default() -> Self {
        ServerTimeouts {
            read_header: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            body_idle: Duration::from_secs(60),
            grace: Duration::from_secs(30),
            min_body_rate: Some(DEFAULT_MIN_BODY_RATE),
        }
    }
}

/// How HTTP/2 advertises HTTP/3 (`Alt-Svc`) to clients.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Http2AltSvc {
    /// Emit `alt-svc` response header on every HTTP/2 response (default).
    #[default]
    Header,
    /// Emit one RFC 7838 section 4 HTTP/2 `ALTSVC` frame (`0x0a`) on stream 0
    /// per authoritative origin instead of repeating `alt-svc` headers.
    Frame,
    /// Omit `Alt-Svc` advertisements on HTTP/2 connections.
    Off,
}

/// How HTTP/2 emits `content-length` on responses delimited by `DATA(END_STREAM)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Http2ContentLength {
    /// Emit `content-length` whenever known (default).
    #[default]
    Always,
    /// Omit redundant `content-length` on ordinary HTTP/2 `DATA(END_STREAM)`
    /// responses (RFC 9113 section 8.1.1 / RFC 9110 section 8.6), while
    /// preserving `content-length` on `HEAD`, `205`, `206`, and whenever a
    /// response has no `DATA(END_STREAM)` body framing.
    Minimal,
}

/// Global HTTP/2 metadata policy block (`http2 { ... }`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Http2Config {
    pub alt_svc: Http2AltSvc,
    pub content_length: Http2ContentLength,
}

#[derive(Debug)]
pub struct Listener {
    pub port: u16,
    pub tls: bool,
    pub hosts: HostTable,
}

/// Host name to site index for one listener.
#[derive(Debug, Default)]
pub struct HostTable {
    pub exact: HashMap<String, usize>,
    /// `*.example.com` stored as `.example.com`; longest suffix wins.
    pub wildcard: Vec<(String, usize)>,
    /// A site with no host (`:8080 { ... }`) catches every name on its port.
    pub any: Option<usize>,
}

impl HostTable {
    /// `host` must already be lowercase and without a port.
    pub fn lookup(&self, host: &str) -> Option<usize> {
        if let Some(&site) = self.exact.get(host) {
            return Some(site);
        }
        self.wildcard
            .iter()
            .filter(|(suffix, _)| {
                // `*` covers exactly one label: `a.example.com`, not `example.com` or `a.b.example.com`.
                host.len() > suffix.len()
                    && host.ends_with(suffix.as_str())
                    && !host[..host.len() - suffix.len()].contains('.')
            })
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|&(_, site)| site)
            .or(self.any)
    }
}

#[derive(Debug)]
pub struct Site {
    /// The first address as written, for logs and metrics labels.
    pub name: String,
    /// Tried in file order; the first match runs.
    pub routes: Vec<Route>,
    /// Per-visitor HTTP request rate limits, tried in file order before
    /// routing; the first matching rule governs the request.
    pub rate_limits: Vec<RateLimitRule>,
    /// Applied to every response this site sends.
    pub response_headers: Vec<HeaderOp>,
    /// Where this site's certificate comes from, if it serves HTTPS.
    pub tls: Option<SiteTls>,
    /// Names its certificate must cover (`example.com`, `*.example.com`).
    pub tls_names: Vec<String>,
    /// `encode`: compress eligible responses.
    pub encode: Option<Encode>,
    /// `cache`: a shared HTTP cache in front of the site's proxy routes.
    pub cache: Option<CacheSpec>,
    /// False after `hsts off`: no default `Strict-Transport-Security`.
    pub hsts: bool,
}

/// `rateLimit [paths...] <count>/<period> [{ burst <count> }]`: per-visitor
/// HTTP request rate limit evaluated in file order before routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitRule {
    pub paths: PathMatcher,
    pub spec: RateLimitSpec,
    pub pos: Pos,
}

/// Validated GCRA rate-limit parameters for one rule. Part of the runtime
/// registry key so reloading an unchanged rule preserves live visitor buckets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RateLimitSpec {
    /// Sustained requests allowed per `period` (`1..=MAX_COUNT`).
    pub count: u32,
    /// Window over which `count` requests are paced (`MIN_PERIOD..=MAX_PERIOD`).
    pub period: Duration,
    /// Maximum back-to-back requests allowed (`1..=MAX_BURST`; defaults to `count`).
    pub burst: u32,
    /// Exact integer GCRA emission interval `ceil(period_ns / count)` (`>= 1`).
    pub emission_interval_ns: u64,
    /// Exact integer GCRA burst window `burst * emission_interval_ns`
    /// (`<= MAX_BURST_WINDOW_NS`, so `now_ns + burst_window_ns` cannot overflow
    /// `u64` for over 583 years of continuous uptime).
    pub burst_window_ns: u64,
}

impl RateLimitSpec {
    pub const MAX_COUNT: u32 = 10_000_000;
    pub const MAX_BURST: u32 = 10_000_000;
    pub const MIN_PERIOD: Duration = Duration::from_millis(1);
    pub const MAX_PERIOD: Duration = Duration::from_secs(86_400);
    /// 365 days in nanoseconds.
    pub const MAX_BURST_WINDOW_NS: u64 = 365 * 86_400 * 1_000_000_000;

    /// Builds a validated spec with exact checked integer arithmetic, returning
    /// `None` if any bound or overflow check fails.
    pub fn new(count: u32, period: Duration, burst: u32) -> Option<RateLimitSpec> {
        if !(1..=Self::MAX_COUNT).contains(&count)
            || !(1..=Self::MAX_BURST).contains(&burst)
            || period < Self::MIN_PERIOD
            || period > Self::MAX_PERIOD
        {
            return None;
        }
        let period_ns = period.as_nanos();
        if u128::from(count) > period_ns {
            return None;
        }
        let tau_ns = period_ns.div_ceil(u128::from(count));
        let burst_window_ns = u128::from(burst)
            .checked_mul(tau_ns)
            .filter(|&window| window <= u128::from(Self::MAX_BURST_WINDOW_NS))?;
        Some(RateLimitSpec {
            count,
            period,
            burst,
            emission_interval_ns: u64::try_from(tau_ns).ok()?,
            burst_window_ns: u64::try_from(burst_window_ns).ok()?,
        })
    }

    /// Configured period in whole milliseconds (for `caph status`).
    pub fn period_ms(&self) -> u64 {
        u64::try_from(self.period.as_millis()).unwrap_or(u64::MAX)
    }

    /// Exact integer GCRA delay variation tolerance
    /// `(burst - 1) * emission_interval_ns`.
    pub fn burst_tolerance_ns(&self) -> u64 {
        self.burst_window_ns
            .saturating_sub(self.emission_interval_ns)
    }
}

/// `cache [size] [{ max_entry <size> }]`: responses the origin marks
/// cacheable (RFC 9111) are kept in memory and served without it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheSpec {
    /// Bytes of stored responses, keys and fields at most.
    pub size: u64,
    /// The largest single response stored; larger ones pass through.
    pub max_entry: u64,
}

impl CacheSpec {
    pub const DEFAULT_SIZE: u64 = 64 << 20;

    /// A sixteenth of the budget per entry by default, so one large file
    /// cannot empty the cache.
    pub fn new(size: u64) -> CacheSpec {
        CacheSpec {
            size,
            max_entry: size / 16,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encode {
    /// Codings offered, most preferred first. The client's q-values decide;
    /// this order breaks ties (Caddy's rule).
    pub codings: Vec<Coding>,
    /// Responses with a known length below this stay uncompressed.
    pub minimum_length: u64,
}

/// A content coding `encode` applies (RFC 9110 section 8.4.1). The IANA
/// registry's other codings, and why we skip them, are recorded in
/// `tools/rfcs.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Coding {
    Zstd,
    Br,
    Gzip,
    Deflate,
}

impl Coding {
    pub const ALL: [Coding; 4] = [Coding::Zstd, Coding::Br, Coding::Gzip, Coding::Deflate];

    /// The registered token, as sent in `Content-Encoding`.
    pub fn token(self) -> &'static str {
        match self {
            Coding::Zstd => "zstd",
            Coding::Br => "br",
            Coding::Gzip => "gzip",
            Coding::Deflate => "deflate",
        }
    }

    /// Precompressed sidecar file extension without the leading dot, if this
    /// coding uses standard on-disk sidecars (`serveFiles`).
    pub fn sidecar_ext(self) -> Option<&'static str> {
        match self {
            Coding::Zstd => Some("zst"),
            Coding::Br => Some("br"),
            Coding::Gzip => Some("gz"),
            Coding::Deflate => None,
        }
    }

    /// A coding token from a Caphfile or `Accept-Encoding` (case-insensitive;
    /// `x-gzip` is gzip, RFC 9110 section 8.4.1.3).
    pub fn parse(token: &[u8]) -> Option<Coding> {
        if token.eq_ignore_ascii_case(b"x-gzip") {
            return Some(Coding::Gzip);
        }
        Coding::ALL
            .into_iter()
            .find(|c| token.eq_ignore_ascii_case(c.token().as_bytes()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteTls {
    /// `tls cert.pem key.pem [fallback]`: a certificate managed outside Caph.
    Files {
        cert: PathBuf,
        key: PathBuf,
        /// When true, also serve this certificate to TLS clients that omit SNI.
        fallback: bool,
    },
    /// No `tls` line: Caph obtains and renews certificates over ACME.
    Managed,
}

#[derive(Debug)]
pub struct Route {
    pub paths: PathMatcher,
    pub handler: Handler,
    pub pos: Pos,
}

#[derive(Debug)]
pub enum Handler {
    Proxy(ProxySpec),
    Respond {
        status: u16,
        /// Known placeholders render per request; other braces stay literal.
        body: Template,
    },
    /// Changes the request path and continues with the next routes.
    Rewrite {
        to: Template,
    },
    Redirect {
        to: Template,
        status: u16,
    },
    Files(FilesSpec),
    /// `module [paths...] <name>`: delegates matching requests to a named module handler.
    Module(String),
}

/// `files [paths...] <root> [{ try ...  index ... }]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesSpec {
    /// Absolute site root; may be a symlink that deploys flip.
    pub root: PathBuf,
    /// `try_files` candidates with `{path}` placeholders, tried in order.
    pub try_files: Vec<String>,
    /// Index file names for directory requests.
    pub index: Vec<String>,
}

#[derive(Debug)]
pub struct ProxySpec {
    pub upstreams: Vec<UpstreamAddr>,
    pub balance: Balance,
    /// Extra attempts on other upstreams when connecting fails; `None` means
    /// every other upstream (a failed connect sent nothing, so it is safe).
    pub retries: Option<u32>,
    pub timeouts: ProxyTimeouts,
    pub header_up: Vec<HeaderOp>,
    pub header_down: Vec<HeaderOp>,
    /// Active health checks of every upstream of the route.
    pub health: Option<Box<HealthCheck>>,
}

/// `health /path { ... }`: a GET sent to each upstream every `interval`.
/// Its state is kept per upstream *and* these settings, so two routes that
/// check one upstream differently never overwrite each other's verdict.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HealthCheck {
    /// Request target in origin form (starts with `/`).
    pub path: String,
    /// `Host` of the probe; the upstream's `host:port` when unset.
    pub host: Option<String>,
    pub interval: Duration,
    pub timeout: Duration,
    /// Statuses that pass, as inclusive ranges (`2xx` is 200..=299).
    pub expect: Vec<(u16, u16)>,
    /// Consecutive passes that bring a failed upstream back.
    pub passes: u32,
    /// Consecutive failures that take a healthy upstream out.
    pub fails: u32,
}

impl HealthCheck {
    /// 2xx and 3xx pass, as in HAProxy and nginx.
    pub const DEFAULT_EXPECT: [(u16, u16); 1] = [(200, 399)];

    pub fn new(path: String) -> HealthCheck {
        HealthCheck {
            path,
            host: None,
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            expect: HealthCheck::DEFAULT_EXPECT.to_vec(),
            passes: 2,
            fails: 3,
        }
    }

    pub fn accepts(&self, status: u16) -> bool {
        self.expect
            .iter()
            .any(|&(low, high)| (low..=high).contains(&status))
    }
}

/// Where an upstream listens: a TCP host and port, or a local Unix domain
/// socket filesystem path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum UpstreamTarget {
    Tcp { host: String, port: u16 },
    Unix(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UpstreamAddr {
    pub target: UpstreamTarget,
    /// HTTPS to the upstream, and how its certificate is checked. Part of
    /// the registry key, so different trust never shares a connection.
    pub tls: Option<UpstreamTls>,
    /// The HTTP version spoken to it; also part of the registry key.
    pub transport: Transport,
}

/// How requests travel to an upstream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Transport {
    /// HTTP/1.1, one request at a time per pooled connection.
    #[default]
    Http1,
    /// HTTP/2 (RFC 9113), many requests multiplexed per connection: needed
    /// for gRPC. Cleartext upstreams speak it with prior knowledge ("h2c",
    /// section 3.3), TLS upstreams must agree to ALPN `h2`.
    Http2,
}

/// How an HTTPS upstream's certificate is verified. There is no switch to
/// skip verification: an internal CA goes in `ca`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpstreamTls {
    /// The name sent as SNI and matched against the certificate; the
    /// upstream's host when unset.
    pub server_name: Option<String>,
    /// PEM bundle of CAs to trust instead of the system roots.
    pub ca: Option<PathBuf>,
}

impl UpstreamAddr {
    /// Maximum pathname bytes for a Linux `sockaddr_un.sun_path` (`unix(7)`):
    /// `sizeof(sun_path) == 108`, reserving one byte for the trailing NUL.
    pub const MAX_UNIX_PATH_LEN: usize = 107;

    /// Plain HTTP/1.1 TCP upstream.
    pub fn tcp(host: impl Into<String>, port: u16) -> UpstreamAddr {
        UpstreamAddr {
            target: UpstreamTarget::Tcp {
                host: host.into(),
                port,
            },
            tls: None,
            transport: Transport::Http1,
        }
    }

    /// Plain HTTP/1.1 Unix domain socket upstream.
    pub fn unix(path: impl Into<PathBuf>) -> UpstreamAddr {
        UpstreamAddr {
            target: UpstreamTarget::Unix(path.into()),
            tls: None,
            transport: Transport::Http1,
        }
    }

    /// For logs and status: `host:port`, `h2c://host:port`,
    /// `https://host:port` (with ` (h2)` for HTTP/2 over TLS), `unix:/path`,
    /// or `h2c+unix:/path`.
    pub fn label(&self) -> String {
        match &self.target {
            UpstreamTarget::Tcp { .. } => match (&self.tls, self.transport) {
                (Some(_), Transport::Http1) => format!("https://{}", self.authority()),
                (Some(_), Transport::Http2) => format!("https://{} (h2)", self.authority()),
                (None, Transport::Http1) => self.authority(),
                (None, Transport::Http2) => format!("h2c://{}", self.authority()),
            },
            UpstreamTarget::Unix(path) => match self.transport {
                Transport::Http1 => format!("unix:{}", path.display()),
                Transport::Http2 => format!("h2c+unix:{}", path.display()),
            },
        }
    }

    /// `host:port` (with IPv6 hosts bracketed) for TCP, or `unix:/path` for
    /// Unix sockets.
    pub fn authority(&self) -> String {
        match &self.target {
            UpstreamTarget::Tcp { host, port } => {
                if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
            UpstreamTarget::Unix(path) => format!("unix:{}", path.display()),
        }
    }

    /// Default `Host` (RFC 9110 section 7.2) or `:authority` (RFC 9113
    /// section 8.3.1) for active health check probes. Slashes are illegal in
    /// `Host`/`:authority`, so Unix socket probes default to `localhost`.
    pub fn default_probe_host(&self) -> String {
        match &self.target {
            UpstreamTarget::Tcp { .. } => self.authority(),
            UpstreamTarget::Unix(_) => "localhost".to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Balance {
    RoundRobin,
    Random,
    First,
    LeastConn,
    /// Smooth weighted round robin: one weight per upstream, in order
    /// (`balance weighted 3 1`).
    Weighted(Vec<u32>),
    /// Two random upstreams, the one with the lower latency EWMA times
    /// requests in flight: routes around a slow upstream.
    P2cEwma,
    /// Rendezvous hash of the client address (IPv4 address, IPv6 /64).
    IpHash,
    /// Rendezvous hash of the request path and query.
    UriHash,
    /// Rendezvous hash of a request header's value (lowercase name); round
    /// robin when the header is absent.
    Header(String),
}

impl Balance {
    pub const NAMES: &'static [&'static str] = &[
        "round_robin",
        "random",
        "first",
        "least_conn",
        "weighted",
        "p2c_ewma",
        "ip_hash",
        "uri_hash",
        "header",
    ];

    /// The policies that take no arguments.
    pub fn parse(name: &str) -> Option<Balance> {
        Some(match name {
            "round_robin" => Balance::RoundRobin,
            "random" => Balance::Random,
            "first" => Balance::First,
            "least_conn" => Balance::LeastConn,
            "p2c_ewma" => Balance::P2cEwma,
            "ip_hash" => Balance::IpHash,
            "uri_hash" => Balance::UriHash,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProxyTimeouts {
    pub connect: Duration,
    /// From sending the request to receiving the response head.
    pub response_header: Duration,
    /// Longest pause while streaming a body in either direction.
    pub idle: Duration,
    /// How long a pooled upstream connection may sit idle. Also capped below
    /// the upstream's own `Keep-Alive: timeout` when it sends one.
    pub keepalive: Duration,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        ProxyTimeouts {
            connect: Duration::from_secs(5),
            response_header: Duration::from_secs(120),
            idle: Duration::from_secs(300),
            keepalive: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub struct HeaderOp {
    pub action: HeaderAction,
    /// Field name as written in the Caphfile; matched case-insensitively.
    pub name: String,
    pub value: Template,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAction {
    /// Replace any existing field.
    Set,
    /// Append another field line.
    Add,
    Remove,
    /// `?Name`: write the field only when the message has none (and no other
    /// rule names it), like Caddy's `header ?Name`.
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr.to_canonical(), ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_table_prefers_exact_then_longest_wildcard_then_any() {
        let mut table = HostTable::default();
        table.exact.insert("app.example.com".into(), 0);
        table.wildcard.push((".example.com".into(), 1));
        table.wildcard.push((".eu.example.com".into(), 2));
        assert_eq!(table.lookup("app.example.com"), Some(0));
        assert_eq!(table.lookup("x.example.com"), Some(1));
        assert_eq!(table.lookup("x.eu.example.com"), Some(2));
        assert_eq!(table.lookup("example.com"), None, "wildcard needs a label");
        assert_eq!(table.lookup("a.b.example.com"), None, "one label only");
        table.any = Some(3);
        assert_eq!(table.lookup("other.org"), Some(3));
    }

    #[test]
    fn cidr_matching() {
        let net = Cidr {
            addr: "10.1.0.0".parse().unwrap(),
            prefix: 16,
        };
        assert!(net.contains("10.1.200.3".parse().unwrap()));
        assert!(!net.contains("10.2.0.1".parse().unwrap()));
        assert!(
            net.contains("::ffff:10.1.0.9".parse().unwrap()),
            "IPv4-mapped IPv6"
        );
        let all = Cidr {
            addr: "0.0.0.0".parse().unwrap(),
            prefix: 0,
        };
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        let v6 = Cidr {
            addr: "2001:db8::".parse().unwrap(),
            prefix: 32,
        };
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn upstream_addr_formatting_and_probe_hosts() {
        let tcp = UpstreamAddr::tcp("127.0.0.1", 8080);
        assert_eq!(tcp.label(), "127.0.0.1:8080");
        assert_eq!(tcp.authority(), "127.0.0.1:8080");
        assert_eq!(tcp.default_probe_host(), "127.0.0.1:8080");

        let v6 = UpstreamAddr::tcp("::1", 9000);
        assert_eq!(v6.authority(), "[::1]:9000");
        assert_eq!(v6.default_probe_host(), "[::1]:9000");

        let unix = UpstreamAddr::unix("/run/app.sock");
        assert_eq!(unix.label(), "unix:/run/app.sock");
        assert_eq!(unix.authority(), "unix:/run/app.sock");
        assert_eq!(unix.default_probe_host(), "localhost");

        let mut h2c_unix = UpstreamAddr::unix("/run/grpc.sock");
        h2c_unix.transport = Transport::Http2;
        assert_eq!(h2c_unix.label(), "h2c+unix:/run/grpc.sock");
        assert_eq!(h2c_unix.authority(), "unix:/run/grpc.sock");
        assert_eq!(h2c_unix.default_probe_host(), "localhost");
    }

    #[test]
    fn rate_limit_spec_checked_integer_math() {
        let spec = RateLimitSpec::new(5, Duration::from_secs(60), 5).unwrap();
        assert_eq!(spec.emission_interval_ns, 12_000_000_000);
        assert_eq!(spec.burst_window_ns, 60_000_000_000);
        assert_eq!(spec.burst_tolerance_ns(), 48_000_000_000);
        assert_eq!(spec.period_ms(), 60_000);

        // Non-divisible period rounds emission interval UP so sustained rate
        // never exceeds the configured count/period.
        let ceil = RateLimitSpec::new(3, Duration::from_secs(1), 1).unwrap();
        assert_eq!(ceil.emission_interval_ns, 333_333_334);
        assert_eq!(ceil.burst_window_ns, 333_333_334);
        assert_eq!(ceil.burst_tolerance_ns(), 0);

        assert!(RateLimitSpec::new(0, Duration::from_secs(1), 1).is_none());
        assert!(RateLimitSpec::new(1, Duration::ZERO, 1).is_none());
        assert!(RateLimitSpec::new(1, Duration::from_secs(1), 0).is_none());
        assert!(RateLimitSpec::new(2_000_000, Duration::from_millis(1), 1).is_none());
        assert!(RateLimitSpec::new(1, Duration::from_secs(86_400), 365).is_some());
        assert!(RateLimitSpec::new(1, Duration::from_secs(86_400), 366).is_none());
    }
}
