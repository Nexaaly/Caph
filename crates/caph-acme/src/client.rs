//! A small HTTPS client for talking to ACME servers, built on our own
//! HTTP/1.1 codec and TLS adapter.
//!
//! ACME traffic is a handful of requests per certificate, so every request
//! uses a fresh connection with `Connection: close`: no pool to go stale and
//! no state carried between requests. RFC 8555 section 6.1 requires HTTPS and
//! a User-Agent; responses are capped at [`MAX_BODY`] because a certificate
//! chain or an order object is a few kilobytes.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use caph_http::{
    h1::{
        body::{Decoder, Step},
        head::{Limits, ResponseHead},
    },
    io::{flush, read_buf, timeout, write_all},
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::net::TcpStream;

const MAX_BODY: usize = 1 << 20;
const USER_AGENT: &str = concat!("caph/", env!("CARGO_PKG_VERSION"));
/// Per-address TCP connect limit so a blackholed first address (such as an
/// unreachable IPv6 AAAA) still leaves time to fall back to the remaining
/// addresses inside the whole-request deadline (RFC 8305).
const CONNECT_PER_ADDR: Duration = Duration::from_secs(5);
/// Upper bound on resolved addresses tried per request so a DNS response with
/// dozens of A/AAAA records cannot stall or amplify outbound dials.
const MAX_CONNECT_ADDRS: usize = 8;

pub struct HttpClient {
    tls: Arc<ClientConfig>,
    /// Whole-request deadline: connect, send, and read the full response.
    timeout: Duration,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// Names lowercased; values as received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of a repeatable field, such as `Link`.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The parts of an `https://` URL we need to send a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    /// Path and query, at least `/`.
    pub target: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Url, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("ACME URLs must use https: `{url}`"))?;
        let (authority, target) = match rest.find(['/', '?', '#']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_owned()),
            Some(i) if rest.as_bytes()[i] == b'?' => (&rest[..i], format!("/{}", &rest[i..])),
            Some(i) => (&rest[..i], "/".to_owned()),
            None => (rest, "/".to_owned()),
        };
        let target = target.split('#').next().unwrap_or("/").to_owned();
        if authority.contains('@')
            || authority.contains('\\')
            || authority.bytes().any(|b| b <= b' ' || b == 0x7f)
            || target.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err(format!("unsupported URL `{url}`"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| format!("bad IPv6 URL `{url}`"))?;
            let port = if after.is_empty() {
                None
            } else if let Some(p) = after.strip_prefix(':') {
                Some(p)
            } else {
                return Err(format!("bad IPv6 URL `{url}`"));
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let port: u16 = match port {
            Some(p) => p.parse().map_err(|_| format!("bad port in `{url}`"))?,
            None => 443,
        };
        if port == 0 {
            return Err(format!("bad port in `{url}`"));
        }
        if host.is_empty() || host.bytes().all(|b| b == b'.') {
            return Err(format!("missing host in `{url}`"));
        }
        Ok(Url {
            host: host.to_ascii_lowercase(),
            port,
            target,
        })
    }

    /// Whether two `https://` URLs share the same origin `(host, port)`
    /// (RFC 6454 section 4).
    pub fn same_origin(&self, other: &Url) -> bool {
        self.host.trim_end_matches('.') == other.host.trim_end_matches('.')
            && self.port == other.port
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl HttpClient {
    pub fn new(roots: RootCertStore) -> Result<HttpClient, String> {
        let tls = caph_tls::config::client_config(roots, &[b"http/1.1"])
            .map_err(|e| format!("TLS client setup failed: {e}"))?;
        Ok(HttpClient {
            tls,
            timeout: Duration::from_secs(30),
        })
    }

    /// Sends one request and reads the whole response.
    pub async fn request(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        accept: &str,
        body: &[u8],
    ) -> Result<Response, String> {
        let parsed = Url::parse(url)?;
        timeout(
            self.timeout,
            self.exchange(method, &parsed, content_type, accept, body),
        )
        .await
        .map_err(|_| format!("{method} {url}: timed out"))?
        .map_err(|e| format!("{method} {url}: {e}"))
    }

    async fn exchange(
        &self,
        method: &str,
        url: &Url,
        content_type: Option<&str>,
        accept: &str,
        body: &[u8],
    ) -> io::Result<Response> {
        let tcp = connect(&url.host, url.port).await?;
        let name = ServerName::try_from(url.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid host name"))?;
        let mut stream = caph_tls::connect(tcp, Arc::clone(&self.tls), name).await?;

        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: {accept}\r\nConnection: close\r\n",
            url.target,
            url.host_header()
        );
        if let Some(content_type) = content_type {
            request.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        if method != "GET" && method != "HEAD" {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(body);
        write_all(&mut stream, &bytes).await?;
        flush(&mut stream).await?;

        let mut buf = Vec::with_capacity(8192);
        let mut head = ResponseHead::new();
        let head_len = loop {
            if let Some(len) = head
                .parse(&buf, &Limits::default())
                .map_err(|e| invalid(e.reason))?
            {
                if (100..200).contains(&head.status()) {
                    // An interim response; the final one follows.
                    buf.drain(..len);
                    head = ResponseHead::new();
                    continue;
                }
                break len;
            }
            if read_buf(&mut stream, &mut buf).await? == 0 {
                return Err(invalid("connection closed before the response head"));
            }
        };
        let headers = head
            .headers()
            .map(|(name, value)| {
                (
                    String::from_utf8_lossy(name).to_ascii_lowercase(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        let status = head.status();
        let framing = head
            .framing(method.as_bytes())
            .map_err(|e| invalid(e.reason))?;
        buf.drain(..head_len);

        let mut decoder = Decoder::new(framing);
        let mut body = Vec::new();
        loop {
            let (consumed, step) = decoder
                .decode(&buf)
                .map_err(|e| invalid_owned(e.to_string()))?;
            match step {
                Step::Data(data) => {
                    if body.len() + data.len() > MAX_BODY {
                        return Err(invalid("response body too large"));
                    }
                    body.extend_from_slice(data);
                    buf.drain(..consumed);
                }
                Step::End => break,
                Step::NeedMore => {
                    buf.drain(..consumed);
                    if read_buf(&mut stream, &mut buf).await? == 0 {
                        decoder
                            .finish_at_eof()
                            .map_err(|e| invalid_owned(e.to_string()))?;
                        break;
                    }
                }
            }
        }
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// Whether `ip` is globally routable (excludes loopback, link-local, RFC 1918
/// private, CGNAT, ULA, unspecified, multicast, broadcast, documentation,
/// reserved, and IPv4-mapped IPv6 ranges per RFC 6890 and RFC 4291).
pub(crate) fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // 0.0.0.0/8 ("this network", RFC 1122 section 3.2.1.3)
        || ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16 (RFC 1918)
        || ip.is_link_local() // 169.254.0.0/16 (RFC 3927, cloud metadata)
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 shared/CGNAT (RFC 6598)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol (RFC 6890)
        || ip.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24 (RFC 5737)
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking (RFC 2544)
        || ip.is_multicast() // 224.0.0.0/4
        || a >= 240) // 240.0.0.0/4 reserved & 255.255.255.255 broadcast
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        // Reject IPv4-mapped IPv6 addresses (::ffff:0:0/96, RFC 4291 section 2.5.5.2).
        return false;
    }
    let seg = ip.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052): permit only when the
    // embedded IPv4 address is itself globally routable.
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::from((u32::from(seg[6]) << 16) | u32::from(seg[7]));
        return is_global_v4(embedded);
    }
    // Only RFC 4291 global unicast (2000::/3) is globally routable, minus
    // deprecated 6to4 (2002::/16, RFC 6890 / RFC 7526, which can embed private
    // or link-local IPv4 addresses) and other IANA special-purpose allocations.
    if (seg[0] & 0xe000) != 0x2000 || seg[0] == 0x2002 {
        return false;
    }
    !(seg[0] == 0x2001
        && (seg[1] == 0x0db8 // documentation (RFC 3849)
            || seg[1] == 0x0002 // benchmarking (RFC 5180)
            || seg[1] == 0x0000 // Teredo / IETF special (RFC 4380)
            || (seg[1] & 0xfff0) == 0x0010 // ORCHID (RFC 4843)
            || (seg[1] & 0xfff0) == 0x0020)) // ORCHIDv2 (RFC 7343)
}

/// Addresses that are never valid outbound targets, even for local/private
/// test CAs or local DNS resolvers (unspecified, multicast, broadcast/reserved,
/// IPv4-mapped IPv6).
pub(crate) fn is_always_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.octets()[0] == 0 || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast() || v6.to_ipv4_mapped().is_some(),
    }
}

/// Whether `host` explicitly names a local or private CA (such as Pebble on
/// `localhost`, a single-label container name, a `.local`/`.internal`/`.home.arpa`
/// host, or a loopback/private IP literal). Public DNS hosts must resolve only
/// to globally routable IPs so DNS rebinding or hostile responses cannot pivot
/// outbound ACME traffic onto loopback, link-local metadata, or private ranges.
pub(crate) fn allows_non_global_peer(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return !is_always_disallowed_ip(ip);
    }
    h.eq_ignore_ascii_case("localhost")
        || h.ends_with(".localhost")
        || !h.contains('.')
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
}

/// Filters resolved socket addresses for `host` before dialing and caps the
/// list at [`MAX_CONNECT_ADDRS`].
fn filter_connect_addrs(host: &str, addrs: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "host name did not resolve",
        ));
    }
    let allow_non_global = allows_non_global_peer(host);
    let mut allowed = Vec::with_capacity(addrs.len().min(MAX_CONNECT_ADDRS));
    for addr in addrs {
        let ok = if allow_non_global {
            !is_always_disallowed_ip(addr.ip())
        } else {
            is_global_ip(addr.ip())
        };
        if ok {
            allowed.push(addr);
            if allowed.len() == MAX_CONNECT_ADDRS {
                break;
            }
        }
    }
    if allowed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refused non-global resolved address for `{host}`"),
        ));
    }
    Ok(allowed)
}

/// Resolves `host` and connects to the first allowed address that answers,
/// bounding each address so a blackholed first address does not consume the
/// whole request timeout.
async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let addrs = filter_connect_addrs(host, addrs)?;
    connect_addrs_with(&addrs, CONNECT_PER_ADDR, TcpStream::connect).await
}

async fn connect_addrs_with<F, Fut>(
    addrs: &[SocketAddr],
    per_addr: Duration,
    mut dial: F,
) -> io::Result<TcpStream>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<TcpStream>>,
{
    let mut last = io::Error::new(io::ErrorKind::NotFound, "host name did not resolve");
    for &addr in addrs.iter().take(MAX_CONNECT_ADDRS) {
        match timeout(per_addr, dial(addr)).await {
            Ok(Ok(stream)) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Ok(Err(e)) => last = e,
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_acme_urls() {
        assert_eq!(
            Url::parse("https://acme-v02.api.letsencrypt.org/directory").unwrap(),
            Url {
                host: "acme-v02.api.letsencrypt.org".into(),
                port: 443,
                target: "/directory".into()
            }
        );
        let local = Url::parse("https://localhost:14000/dir").unwrap();
        assert_eq!(
            (local.port, local.host_header()),
            (14000, "localhost:14000".into())
        );
        let v6 = Url::parse("https://[::1]:14000").unwrap();
        assert_eq!((v6.host.as_str(), v6.target.as_str()), ("::1", "/"));
        assert_eq!(v6.host_header(), "[::1]:14000");
        assert_eq!(Url::parse("https://a.test?x=1").unwrap().target, "/?x=1");
        assert_eq!(
            Url::parse("https://ca.example#frag").unwrap(),
            Url {
                host: "ca.example".into(),
                port: 443,
                target: "/".into()
            }
        );
        assert_eq!(
            Url::parse("https://ca.example:8443#frag").unwrap(),
            Url {
                host: "ca.example".into(),
                port: 8443,
                target: "/".into()
            }
        );
        assert_eq!(
            Url::parse("https://ca.example?x=1#frag").unwrap(),
            Url {
                host: "ca.example".into(),
                port: 443,
                target: "/?x=1".into()
            }
        );
        assert!(
            Url::parse("http://a.test/").is_err(),
            "plain HTTP is refused"
        );
        assert!(Url::parse("https://user@a.test/").is_err());
        assert!(Url::parse("https://a.test/a b").is_err());
        assert!(Url::parse("https://:443/").is_err());
        assert!(Url::parse("https://a.test:0/").is_err());
        assert!(Url::parse("https://../dir").is_err());
        assert!(Url::parse("https://a.test\\b.test/").is_err());
        assert!(Url::parse("https://[::1]evil.test/").is_err());

        let base = Url::parse("https://acme-v02.api.letsencrypt.org/directory").unwrap();
        assert!(base.same_origin(
            &Url::parse("https://ACME-V02.API.LETSENCRYPT.ORG:443/acme/new-order").unwrap()
        ));
        assert!(base.same_origin(
            &Url::parse("https://acme-v02.api.letsencrypt.org./acme/new-nonce").unwrap()
        ));
        assert!(
            !base.same_origin(&Url::parse("https://acme-v02.api.letsencrypt.org:8443/x").unwrap())
        );
        assert!(!base.same_origin(&Url::parse("https://169.254.169.254/latest").unwrap()));
    }

    #[test]
    fn ip_filter_blocks_non_global_addresses_for_public_hosts_and_caps_attempts() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:1.1.1.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:0101:0101::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_global_ip(ip), "expected non-global rejection for {ip}");
        }
        for public in [
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700::1111",
            "2a01:4f8::1",
            "64:ff9b::1.1.1.1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(is_global_ip(ip), "expected global IP {ip} to be allowed");
        }

        // Public CA host: non-global resolved IPs are rejected before connect.
        let err = filter_connect_addrs(
            "acme-v02.api.letsencrypt.org",
            vec![
                "127.0.0.1:443".parse().unwrap(),
                "169.254.169.254:443".parse().unwrap(),
                "[::ffff:127.0.0.1]:443".parse().unwrap(),
            ],
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Local/private Pebble and internal CAs remain permitted.
        for local_host in ["localhost", "pebble", "ca.internal", "127.0.0.1", "::1"] {
            let addrs = filter_connect_addrs(
                local_host,
                vec![
                    "127.0.0.1:14000".parse().unwrap(),
                    "[::1]:14000".parse().unwrap(),
                ],
            )
            .unwrap();
            assert_eq!(addrs.len(), 2, "{local_host}");
        }
        // Unspecified/IPv4-mapped addresses remain disallowed even for localhost.
        assert_eq!(
            filter_connect_addrs(
                "localhost",
                vec![
                    "0.0.0.0:14000".parse().unwrap(),
                    "[::ffff:127.0.0.1]:14000".parse().unwrap(),
                ]
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Resolved addresses are capped at MAX_CONNECT_ADDRS (8).
        let many: Vec<SocketAddr> = (1..=20)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, i)), 443))
            .collect();
        let filtered = filter_connect_addrs("acme.example.com", many.clone()).unwrap();
        assert_eq!(filtered.len(), MAX_CONNECT_ADDRS);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut tried = 0usize;
            let res = connect_addrs_with(&many, Duration::from_millis(20), |_| {
                tried += 1;
                async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")) }
            })
            .await;
            assert!(res.is_err());
            assert_eq!(tried, MAX_CONNECT_ADDRS);
        });
    }

    #[test]
    fn blackholed_first_address_falls_back_to_second_within_per_addr_timeout() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v4_addr = listener.local_addr().unwrap();
            let blackhole: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
            let started = std::time::Instant::now();
            let stream = connect_addrs_with(
                &[blackhole, v4_addr],
                Duration::from_millis(50),
                |addr| async move {
                    if addr == blackhole {
                        std::future::pending::<io::Result<TcpStream>>().await
                    } else {
                        TcpStream::connect(addr).await
                    }
                },
            )
            .await
            .expect("fell back to IPv4 listener");
            assert_eq!(stream.peer_addr().unwrap(), v4_addr);
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "fallback took {:?}",
                started.elapsed()
            );
        });
    }
}
