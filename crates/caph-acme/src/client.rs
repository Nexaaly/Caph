//! A small HTTPS client for talking to ACME servers, built on our own
//! HTTP/1.1 codec and TLS adapter.
//!
//! ACME traffic is a handful of requests per certificate, so every request
//! uses a fresh connection with `Connection: close`: no pool to go stale and
//! no state carried between requests. RFC 8555 section 6.1 requires HTTPS and
//! a User-Agent; responses are capped at [`MAX_BODY`] because a certificate
//! chain or an order object is a few kilobytes.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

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
#[derive(Debug, PartialEq, Eq)]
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
        let (authority, target) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_owned()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_owned()),
        };
        let target = target.split('#').next().unwrap_or("/").to_owned();
        if authority.contains('@') || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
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
        let port = match port {
            Some(p) => p.parse().map_err(|_| format!("bad port in `{url}`"))?,
            None => 443,
        };
        if host.is_empty() {
            return Err(format!("missing host in `{url}`"));
        }
        Ok(Url {
            host: host.to_ascii_lowercase(),
            port,
            target,
        })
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

/// Resolves `host` and connects to the first address that answers, bounding
/// each address so a blackholed first address does not consume the whole
/// request timeout.
async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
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
    for &addr in addrs {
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
        assert!(
            Url::parse("http://a.test/").is_err(),
            "plain HTTP is refused"
        );
        assert!(Url::parse("https://user@a.test/").is_err());
        assert!(Url::parse("https://a.test/a b").is_err());
        assert!(Url::parse("https://:443/").is_err());
        assert!(Url::parse("https://[::1]evil.test/").is_err());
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
