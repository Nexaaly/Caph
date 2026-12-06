//! DNS-01 end to end against Pebble, through a delegated zone. Pebble looks
//! records up at a scripted recursive resolver (`caph_dns::testing`), which
//! holds the operator's signpost (`_acme-challenge.example.test CNAME
//! example.test.acme.test.`) and forwards the zone `acme.test` to Caph's
//! own DNS listener, as the real delegation would. Caph's manager,
//! readiness probe and DNS listener run as in production.
//!
//! 1. Without the signpost the diagnosis names the record to add, and
//!    nothing is ordered: the wildcard waits for its base.
//! 2. With it, the probe finds the chain, the wildcard `[example.test,
//!    *.example.test]` is issued over DNS-01, every subdomain is served it,
//!    and the exact units (`example.test`, `www.example.test`) rest on it.
//! 3. Renewing a name the wildcard covers renews the wildcard.
//!
//! Along the way another server holds the DNS port at first, as the old
//! process does during a live upgrade: the probe must wait for our own
//! listener instead of calling the base broken.
//!
//! Pebble is a dev-only tool; without it the test prints a notice and passes
//! (or fails under `CAPH_REQUIRE_TOOLS=1`).

mod common;

use std::{
    fs::File,
    net::{Ipv4Addr, SocketAddr, TcpListener as StdListener},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Arc,
    time::{Duration, Instant},
};

use caph_acme::{
    Readiness,
    dns01::{self, Diagnosis, Link},
};
use caph_codec::base64::pem;
use caph_dns::wire::{self, Data, Name};
use caph_obs::tasks::Heartbeat;
use caph_proxy::Shared;
use tokio::net::TcpStream;

fn find(binary: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PEBBLE_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(Path::new(&home).join("go/bin"));
    }
    dirs.into_iter()
        .map(|d| d.join(binary))
        .find(|p| p.is_file())
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
        assert!(Instant::now() < deadline, "port {port} never opened");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn eventually<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn leaf(shared: &Shared, name: &str) -> Option<caph_tls::x509::CertInfo> {
    let certified = shared.certs.lookup(name)?;
    Some(caph_tls::x509::parse(&certified.cert[0]).unwrap())
}

/// Another name server for `acme.test` on `port`, with no values: what a
/// draining old process looks like to the probe.
async fn decoy(port: u16) -> Vec<tokio::task::JoinHandle<()>> {
    use caph_dns::{
        answer::Zone,
        rrl::Limiter,
        server::{self, Snapshot},
    };
    let name = |text: &str| Name::parse(text).unwrap();
    let snapshot = Arc::new(Snapshot {
        zone: Arc::new(
            Zone::new(
                name("acme.test"),
                name("acme-ns.test"),
                name("hostmaster.acme.test"),
                vec![name("example.test.acme.test")],
            )
            .unwrap(),
        ),
        txt: Arc::new(|_: &Name| Vec::new()),
    });
    let handler: server::Handler = Arc::new(move || Arc::clone(&snapshot));
    let rrl = Arc::new(std::sync::Mutex::new(Limiter::new(1000, 1000, 16)));
    let udp = Arc::new(
        tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap(),
    );
    let tcp = Arc::new(
        tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap(),
    );
    let (h, r) = (Arc::clone(&handler), Arc::clone(&rrl));
    vec![
        tokio::spawn(async move {
            let _ = server::serve_udp(udp, h, r, Heartbeat::detached()).await;
        }),
        tokio::spawn(async move {
            let _ = server::serve_tcp(tcp, handler, rrl, Heartbeat::detached()).await;
        }),
    ]
}

#[test]
fn issues_a_wildcard_over_dns01_through_the_delegated_zone() {
    let Some(pebble) = find("pebble") else {
        common::skip("pebble is not installed");
        return;
    };
    let dir = std::env::temp_dir().join(format!("caph-dns01-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let listener_cert =
        caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    let ca_root = dir.join("pebble-listener.pem");
    std::fs::write(&ca_root, pem("CERTIFICATE", &listener_cert.cert_der)).unwrap();
    std::fs::write(
        dir.join("pebble-listener.key"),
        pem("PRIVATE KEY", &listener_cert.key_pkcs8),
    )
    .unwrap();
    let [http, https, acme, management, dns] = [(); 5].map(|()| free_port());

    caph_obs::log::init(caph_obs::log::Level::Debug);
    common::block_on(async {
        let shim = caph_dns::testing::Resolver::start(
            Some((
                Name::parse("acme.test").unwrap(),
                SocketAddr::from(([127, 0, 0, 1], dns)),
            )),
            Some(Ipv4Addr::LOCALHOST),
        )
        .await;
        let config = format!(
            r#"{{"pebble": {{
                "listenAddress": "127.0.0.1:{acme}",
                "managementListenAddress": "127.0.0.1:{management}",
                "certificate": "{d}/pebble-listener.pem",
                "privateKey": "{d}/pebble-listener.key",
                "httpPort": {http}, "tlsPort": {https},
                "ocspResponderURL": "", "externalAccountBindingRequired": false,
                "retryAfter": {{"authz": 1, "order": 1}}
            }}}}"#,
            d = dir.display()
        );
        std::fs::write(dir.join("pebble.json"), config).unwrap();
        let log = File::create(dir.join("pebble.log")).unwrap();
        let _pebble = Process(
            Command::new(pebble)
                .arg("-config")
                .arg(dir.join("pebble.json"))
                .args(["-dnsserver", &shim.addr.to_string()])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("start pebble"),
        );
        wait_for_port(acme).await;

        let caphfile = format!(
            "{{\n  http_port {http}\n  https_port {https}\n  \
             acme_ca https://localhost:{acme}/dir\n  acme_ca_root {root}\n  storage {state}\n  \
             acme_dns acme.test ns acme-ns.test {{\n    port {dns}\n    listen 127.0.0.1\n    \
             resolver {shim}\n  }}\n}}\n\
             example.test, www.example.test, *.example.test {{\n  respond \"wild\"\n}}\n",
            root = ca_root.display(),
            state = dir.join("state").display(),
            shim = shim.addr,
        );
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        // The DNS port is still held by another server for the zone, as by
        // the old process during a live upgrade: it knows the zone, not our
        // values. Our listener retries until it lets go.
        let decoy = decoy(dns).await;
        tokio::spawn(caph_proxy::dns::run(
            Arc::clone(&shared),
            Heartbeat::detached(),
        ));
        tokio::spawn(Arc::clone(&shared.acme).run(Heartbeat::detached()));

        // 1. No signpost yet: the diagnosis names the record, nothing is ordered.
        let settings = shared.acme.dns_settings().unwrap();
        let resolver = caph_dns::resolve::Resolver::new(vec![shim.addr]);
        let diagnosis =
            caph_acme::dns01::diagnose(&resolver, &settings, "example.test", &["x".into()]).await;
        match &diagnosis {
            Diagnosis::NotReady(why) => assert!(
                why.contains("`_acme-challenge.example.test CNAME example.test.acme.test.`"),
                "{why}"
            ),
            other => panic!("expected not ready, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(leaf(&shared, "example.test").is_none(), "nothing ordered");

        // 2. The operator adds the signpost; the probe finds the chain.
        shim.set(
            "_acme-challenge.example.test",
            wire::CNAME,
            vec![Data::Name(Name::parse("example.test.acme.test").unwrap())],
        );
        let listener = Arc::clone(&shared);
        tokio::spawn(caph_acme::dns01::run(
            Arc::clone(&shared.acme),
            Heartbeat::detached(),
            move || caph_proxy::dns::answering(&listener),
        ));
        // While the decoy answers, the probe waits: it would otherwise find
        // the decoy answering without our value and call the base broken.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(matches!(
            *shared.dns.lock().unwrap(),
            caph_proxy::dns::Listening::Failed(_)
        ));
        assert_eq!(
            shared.acme.dns_readiness(),
            [("example.test".to_owned(), Readiness::Unknown)]
        );
        for task in decoy {
            task.abort();
        }
        let issued = eventually("the wildcard certificate", || {
            leaf(&shared, "anything.example.test")
        })
        .await;
        assert!(issued.dns_names.iter().any(|n| n == "*.example.test"));
        assert!(issued.dns_names.iter().any(|n| n == "example.test"));
        let status = shared.acme.status();
        let wildcard = status.iter().find(|s| s.name == "*.example.test").unwrap();
        assert_eq!(wildcard.method, "dns-01");
        assert_eq!(wildcard.dns, Some(Readiness::Ready));
        for exact in ["example.test", "www.example.test"] {
            let unit = status.iter().find(|s| s.name == exact).unwrap();
            assert!(unit.dormant, "{exact} rests on the wildcard");
            assert_eq!(unit.expires, None, "{exact} never ordered its own");
            assert_eq!(leaf(&shared, exact).unwrap().serial, issued.serial);
        }

        // What `caph check` and `status` show: every link in place.
        assert_eq!(
            dns01::signpost(&resolver, &settings, "example.test").await,
            Link::Ok(())
        );
        assert_eq!(
            dns01::delegation(&resolver, &settings).await,
            Link::Ok(Ipv4Addr::LOCALHOST.into())
        );
        let listener = SocketAddr::from(([127, 0, 0, 1], dns));
        assert_eq!(
            dns01::name_server(&resolver, &settings, "example.test", listener, &[]).await,
            Link::Ok(())
        );
        assert_eq!(
            *shared.dns.lock().unwrap(),
            caph_proxy::dns::Listening::On(dns)
        );
        assert_eq!(
            shared.acme.dns_readiness(),
            [("example.test".to_owned(), Readiness::Ready)]
        );

        // 3. Renewing a covered name renews the wildcard.
        assert!(shared.acme.renew_now("www.example.test"));
        eventually("the renewed wildcard", || {
            leaf(&shared, "anything.example.test").filter(|l| l.serial != issued.serial)
        })
        .await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}
