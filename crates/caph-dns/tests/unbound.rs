//! Unbound QNAME minimisation and local CNAME to our stub zone.
mod common;
use std::{
    fs,
    io::Read,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn unbound_follows_local_cname_through_minimised_stub_zone() {
    if !common::have("unbound") || !common::have("dig") {
        common::skip("unbound or dig is unavailable");
        return;
    }
    common::block_on(async {
        let auth = common::start(false).await;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("caph-dns-unbound-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let config = dir.join("unbound.conf");
        let content = format!(
            "server:\n  do-daemonize: no\n  chroot: \"\"\n  username: \"\"\n  directory: \"{}\"\n  interface: 127.0.0.1@{port}\n  access-control: 127.0.0.0/8 allow\n  do-not-query-localhost: no\n  qname-minimisation: yes\n  module-config: \"iterator\"\n  use-syslog: no\n  pidfile: \"\"\n  local-zone: \"_acme-challenge.example.test.\" redirect\n  local-data: \"_acme-challenge.example.test. 1 IN CNAME example.org.acme.test.\"\nstub-zone:\n  name: \"acme.test.\"\n  stub-addr: 127.0.0.1@{}\n  stub-prime: no\n",
            dir.display(),
            auth.address.port()
        );
        fs::write(&config, &content).unwrap();
        let child = Command::new("unbound")
            .arg("-d")
            .arg("-c")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = ChildGuard(child);
        let resolver = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut output = None;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(status) = child.0.try_wait().unwrap() {
                let mut stderr = String::new();
                if let Some(pipe) = child.0.stderr.as_mut() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!("unbound exited early: {status}: {stderr}; config: {content}");
            }
            let got =
                common::dig(resolver, &["_acme-challenge.example.test", "TXT", "+short"]).await;
            if String::from_utf8_lossy(&got.stdout).contains("dns01-proof") {
                output = Some(got);
                break;
            }
        }
        assert!(
            output.is_some(),
            "Unbound did not resolve the local CNAME to the stub TXT"
        );
        drop(child);
        drop(auth);
        fs::remove_dir_all(dir).unwrap();
    });
}
