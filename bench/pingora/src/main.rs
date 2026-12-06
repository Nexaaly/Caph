//! The Pingora entrant of the Caph proxy benchmark: the minimal reverse
//! proxy an operator would write with Pingora, forwarding every request to one
//! origin over pooled HTTP/1.1 keep-alive connections.
//!
//! Usage: `pingora-bench -c /etc/pingora.yaml` (Pingora's standard options;
//! `pingora-bench --help` lists them).

use async_trait::async_trait;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;

const ORIGIN: &str = "127.0.0.1:9000";
const PLAIN_ADDR: &str = "0.0.0.0:8006";
const TLS_ADDR: &str = "0.0.0.0:8446";
const CERT: &str = "/certs/bench.local.pem";
const KEY: &str = "/certs/bench.local.key";

struct Bench;

#[async_trait]
impl ProxyHttp for Bench {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(&self, _session: &mut Session, _ctx: &mut ()) -> Result<Box<HttpPeer>> {
        // Plain HTTP/1.1 to the origin; Pingora pools the connections.
        Ok(Box::new(HttpPeer::new(ORIGIN, false, String::new())))
    }

    // `logging` keeps Pingora's default no-op: nothing is printed per request.
}

fn main() {
    // Warnings and errors only, like the other entrants (RUST_LOG overrides).
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    // Pingora's rustls backend installs ring as the process default only when
    // no provider is installed yet, so installing aws-lc-rs first makes the
    // TLS listener run on the same crypto as Caph.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("no rustls crypto provider is installed yet");

    let mut server = Server::new(Some(Opt::parse_args())).expect("server configuration");
    server.bootstrap();

    let mut proxy = http_proxy_service(&server.configuration, Bench);
    proxy.add_tcp(PLAIN_ADDR);
    let mut tls = TlsSettings::intermediate(CERT, KEY).expect("TLS settings");
    tls.enable_h2(); // ALPN h2 + http/1.1; Pingora's default is HTTP/1.1 only
    proxy.add_tls_with_settings(TLS_ADDR, None, tls);

    server.add_service(proxy);
    server.run_forever();
}
