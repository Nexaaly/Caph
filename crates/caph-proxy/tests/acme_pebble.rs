//! Automatic HTTPS end to end against Pebble, the ACME test CA Let's Encrypt
//! publishes: the real listeners answer HTTP-01, the manager obtains
//! certificates, and a client verifies them against Pebble's root. Then
//! renewal information (RFC 9773): the windows Pebble suggests, and a window
//! moved into the past that makes a restarted instance renew at once, naming
//! the certificate it replaces, even though its manager task crashed first
//! and was restarted by supervision. Along the way `status` must explain
//! itself: the account URL (kept across the restart) and, for a name whose
//! validation fails, the error, the attempt count and the next attempt.
//!
//! Pebble is a dev-only tool. Without it this test prints a notice and passes:
//!
//! ```sh
//! go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest
//! go install github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
//! ```
//!
//! Pebble rejects 30% of valid nonces here, so the badNonce retry path runs.

mod common;

use std::{
    fs::File,
    net::TcpListener as StdListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use caph_acme::client::HttpClient;
use caph_codec::{base64::pem, json::Value, time::rfc3339_millis};
use caph_http::io::{read_buf, write_all};
use caph_obs::tasks::Heartbeat;
use caph_proxy::{Shared, accept_loop};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};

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

/// Kills the child process when the test ends, pass or fail.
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

/// Serves `shared` on clones of `sockets`. Sending `true` stops it and leaves
/// the sockets listening for the next instance, like a restart would.
fn serve(shared: &Arc<Shared>, sockets: &[(StdListener, u16, bool)]) -> watch::Sender<bool> {
    let (stop, stopped) = watch::channel(false);
    for (socket, port, tls) in sockets {
        let socket = socket.try_clone().unwrap();
        socket.set_nonblocking(true).unwrap();
        tokio::spawn(accept_loop(
            Arc::clone(shared),
            TcpListener::from_std(socket).unwrap(),
            *port,
            *tls,
            stopped.clone(),
        ));
    }
    stop
}

/// Waits for `ready` to return something, polling every 200 ms.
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

fn serial(shared: &Shared, name: &str) -> Option<Vec<u8>> {
    let leaf = shared.certs.lookup(name)?;
    Some(caph_tls::x509::parse(&leaf.cert[0]).unwrap().serial)
}

/// A plain-HTTP POST to pebble-challtestsrv's management API.
async fn dns_management_post(port: u16, path: &str, body: &str) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    write_all(&mut stream, request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    while read_buf(&mut stream, &mut reply).await.unwrap_or(0) > 0 {}
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{path}: {reply}");
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn issues_certificates_from_pebble_over_http01() {
    let (Some(pebble), Some(challtestsrv)) = (find("pebble"), find("pebble-challtestsrv")) else {
        common::skip("pebble and pebble-challtestsrv are not installed");
        return;
    };
    let dir = std::env::temp_dir().join(format!("caph-pebble-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Pebble's own HTTPS listener certificate, trusted by our ACME client.
    let listener_cert =
        caph_tls::selfsigned::generate(&["localhost"], Duration::from_secs(3600), &[]).unwrap();
    let ca_root = dir.join("pebble-listener.pem");
    std::fs::write(&ca_root, pem("CERTIFICATE", &listener_cert.cert_der)).unwrap();
    std::fs::write(
        dir.join("pebble-listener.key"),
        pem("PRIVATE KEY", &listener_cert.key_pkcs8),
    )
    .unwrap();

    let [http, https, acme, management, dns, dns_management] = [(); 6].map(|()| free_port());
    let _dns = Process(
        Command::new(challtestsrv)
            .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
            .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
            .args(["-management", &format!("127.0.0.1:{dns_management}")])
            .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start pebble-challtestsrv"),
    );
    let config = format!(
        r#"{{"pebble": {{
            "listenAddress": "127.0.0.1:{acme}",
            "managementListenAddress": "127.0.0.1:{management}",
            "certificate": "{d}/pebble-listener.pem",
            "privateKey": "{d}/pebble-listener.key",
            "httpPort": {http}, "tlsPort": {https},
            "ocspResponderURL": "", "externalAccountBindingRequired": false,
            "retryAfter": {{"authz": 1, "order": 1}},
            "profiles": {{
                "default": {{"description": "90 days", "validityPeriod": 7776000}},
                "shortlived": {{"description": "6 days", "validityPeriod": 518400}}
            }}
        }}}}"#,
        d = dir.display()
    );
    std::fs::write(dir.join("pebble.json"), config).unwrap();
    let pebble_log = dir.join("pebble.log");
    let log = File::create(&pebble_log).unwrap();
    let _pebble = Process(
        Command::new(pebble)
            .arg("-config")
            .arg(dir.join("pebble.json"))
            .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "30")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start pebble"),
    );

    let caphfile = format!(
        "{{\n  http_port {http}\n  https_port {https}\n  email ops@example.test\n  \
         acme_ca https://localhost:{acme}/dir\n  acme_ca_root {root}\n  \
         acme_profile shortlived\n  storage {state}\n}}\n\
         a.example.test {{\n  respond \"hello from acme\"\n}}\n\
         b.example.test {{\n  respond \"b\"\n}}\n\
         c.example.test {{\n  respond \"c\"\n}}\n",
        root = ca_root.display(),
        state = dir.join("state").display()
    );

    // Debug level shows the badNonce retries Pebble provokes (with --nocapture).
    caph_obs::log::init(caph_obs::log::Level::Debug);
    block_on(async {
        wait_for_port(acme).await;
        wait_for_port(management).await;
        wait_for_port(dns_management).await;
        // c.example.test resolves where nothing listens: its validation fails.
        dns_management_post(
            dns_management,
            "/add-a",
            r#"{"host": "c.example.test", "addresses": ["127.0.0.2"]}"#,
        )
        .await;
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let sockets = [(http, false), (https, true)]
            .map(|(port, tls)| (StdListener::bind(("127.0.0.1", port)).unwrap(), port, tls));
        let stop = serve(&shared, &sockets);
        tokio::spawn(Arc::clone(&shared.acme).run(Heartbeat::detached()));

        let deadline = Instant::now() + Duration::from_secs(90);
        while shared.certs.lookup("a.example.test").is_none()
            || shared.certs.lookup("b.example.test").is_none()
        {
            assert!(Instant::now() < deadline, "no certificates after 90s");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        // Pebble generates a fresh root per run; fetch it from the management API.
        let mut trust = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&std::fs::read(&ca_root).unwrap()) {
            trust.add(cert.unwrap()).unwrap();
        }
        let management_client = HttpClient::new(trust).unwrap();
        let root_pem = management_client
            .request(
                "GET",
                &format!("https://localhost:{management}/roots/0"),
                None,
                "*/*",
                b"",
            )
            .await
            .unwrap()
            .body;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&root_pem) {
            roots.add(cert.unwrap()).unwrap();
        }

        let client = caph_tls::config::client_config(roots, &[b"http/1.1"]).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        let mut tls =
            caph_tls::connect(tcp, client, ServerName::try_from("a.example.test").unwrap())
                .await
                .expect("the issued chain verifies against Pebble's root");
        write_all(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: a.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut reply = Vec::new();
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(2), read_buf(&mut tls, &mut reply)).await
        {
            if n == 0 {
                break;
            }
        }
        let reply = String::from_utf8_lossy(&reply);
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.ends_with("hello from acme"),
            "{reply}"
        );
        // HTTPS sites send HSTS by default (RFC 6797)...
        assert!(
            reply.contains("\r\nStrict-Transport-Security: max-age=31536000\r\n"),
            "{reply}"
        );
        // ...and never over plain HTTP (section 7.2): the redirect has none.
        let mut plain = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        write_all(
            &mut plain,
            b"GET / HTTP/1.1\r\nHost: a.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut redirect = Vec::new();
        while read_buf(&mut plain, &mut redirect).await.unwrap_or(0) > 0 {}
        let redirect = String::from_utf8_lossy(&redirect);
        assert!(redirect.starts_with("HTTP/1.1 308"), "{redirect}");
        assert!(
            !redirect
                .to_ascii_lowercase()
                .contains("strict-transport-security"),
            "{redirect}"
        );

        let leaf = shared.certs.lookup("a.example.test").unwrap();
        let info = caph_tls::x509::parse(&leaf.cert[0]).unwrap();
        let lifetime = info.not_after.duration_since(info.not_before).unwrap();
        assert!(
            lifetime <= Duration::from_secs(518_400),
            "the shortlived profile was requested, got {lifetime:?}"
        );

        // The account is known and stored, with the CAA record (RFC 8657)
        // naming the CA identity from Pebble's directory.
        let account = shared.acme.account().expect("account URL learned");
        assert!(
            account
                .url
                .starts_with(&format!("https://localhost:{acme}/")),
            "{account:?}"
        );
        assert_eq!(
            account.caa,
            Some(format!(
                "0 issue \"pebble.letsencrypt.org; accounturi={}\"",
                account.url
            ))
        );

        // A failed validation explains itself in status, with the backoff.
        let failed = eventually("c.example.test to fail", || {
            let status = shared.acme.status();
            status
                .into_iter()
                .find(|c| c.name == "c.example.test" && c.failures > 0)
        })
        .await;
        let (failed_at, message) = failed.last_error.as_ref().expect("the error is kept");
        assert!(message.contains("c.example.test"), "{failed:?}");
        let retry = failed.retry_at.expect("next attempt shown");
        // Measured from the failure, not from now: an earlier certificate
        // may have spent its own backoff before this check runs.
        assert!(retry > *failed_at + Duration::from_secs(30), "{failed:?}");
        assert_eq!((failed.method, failed.expires), ("http-01", None));

        // RFC 9773 section 4.3: renewal information right after issuance.
        // Pebble suggests two days around the two-thirds point.
        let plans = eventually("renewal windows", || {
            let status = shared.acme.status();
            let issued: Vec<_> = status.into_iter().filter(|c| c.expires.is_some()).collect();
            issued
                .iter()
                .all(|c| c.window.is_some() && c.failures == 0 && c.last_error.is_none())
                .then_some(issued)
        })
        .await;
        assert_eq!(plans.len(), 2);
        for plan in &plans {
            let (window, renew_at) = (plan.window.unwrap(), plan.renew_at.unwrap());
            assert!(
                window.start <= renew_at && renew_at < window.end,
                "renewal is scheduled inside the window: {plan:?}"
            );
            assert!(renew_at > SystemTime::now(), "{plan:?}");
        }

        // The CA moves a.example.test's window into the past, as after an
        // incident. Pebble answers renewal information for it that way.
        let leaf = shared.certs.lookup("a.example.test").unwrap();
        let ago = |seconds| rfc3339_millis(SystemTime::now() - Duration::from_secs(seconds));
        let body = Value::Object(vec![
            (
                "Certificate".into(),
                Value::string(pem("CERTIFICATE", &leaf.cert[0])),
            ),
            (
                "ARIResponse".into(),
                Value::string(format!(
                    r#"{{"suggestedWindow": {{"start": "{}", "end": "{}"}}}}"#,
                    ago(7200),
                    ago(3600)
                )),
            ),
        ])
        .to_string();
        let set = management_client
            .request(
                "POST",
                &format!("https://localhost:{management}/set-renewal-info/"),
                Some("application/json"),
                "*/*",
                body.as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(set.status, 200, "{}", String::from_utf8_lossy(&set.body));
        let (old_a, old_b) = (
            serial(&shared, "a.example.test").unwrap(),
            serial(&shared, "b.example.test").unwrap(),
        );

        // A restart serves the stored certificates before talking to any CA,
        // then checks renewal information at once and renews a.example.test.
        stop.send(true).unwrap();
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let restarted = Shared::new(config).unwrap();
        assert_eq!(
            restarted.acme.account().map(|a| a.url),
            Some(account.url.clone()),
            "the account URL is known before any CA contact"
        );
        assert_eq!(serial(&restarted, "a.example.test"), Some(old_a.clone()));
        assert_eq!(serial(&restarted, "b.example.test"), Some(old_b.clone()));
        let _stop = serve(&restarted, &sockets);
        // Supervised, and made to crash before its first job: the restarted
        // manager must still do the renewal (the state lives in `Manager`).
        let acme = Arc::clone(&restarted.acme);
        caph_proxy::supervise::supervise(
            "acme (pebble test)",
            Duration::from_secs(60),
            move |beat| Arc::clone(&acme).run(beat),
        );
        assert!(caph_obs::tasks::inject_panic("acme (pebble test)"));
        eventually("a.example.test to be renewed", || {
            serial(&restarted, "a.example.test").filter(|s| *s != old_a)
        })
        .await;
        // The replacement gets its own window, fetched after issuance.
        eventually("the new certificate's window", || {
            let status = restarted.acme.status();
            let a = status.iter().find(|c| c.name == "a.example.test")?;
            a.renew_at
                .filter(|at| a.window.is_some() && *at > SystemTime::now())
        })
        .await;
        assert_eq!(
            serial(&restarted, "b.example.test"),
            Some(old_b),
            "b.example.test's window is still ahead"
        );
        let crashed = caph_obs::tasks::snapshot()
            .into_iter()
            .find(|t| t.name == "acme (pebble test)")
            .map(|t| t.restarts);
        assert_eq!(
            crashed,
            Some(1),
            "the manager crashed once and was restarted"
        );
    });
    // RFC 9773 section 5: the renewal order named its predecessor.
    let log = std::fs::read_to_string(&pebble_log).unwrap();
    assert!(
        log.contains("is a replacement of"),
        "Pebble saw no replacement order:\n{log}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
