//! WebSocket conformance through the proxy with the Autobahn testsuite
//! (Docker image `crossbario/autobahn-testsuite`, dev-only): its fuzzing
//! client runs every case twice in one run, once against Autobahn's echo
//! server directly and once through Caph to the same server. The proxy
//! must be transparent: through Caph, every case behaves exactly as it
//! does directly, and none fails. Performance cases (9.*) and
//! permessage-deflate (12.*, 13.*), which only exercise the echo server,
//! are left out to keep the run short.
//!
//! One exception, measured rather than assumed: in the "echo a message,
//! then break the protocol" cases of groups 3 (reserved bits) and 4
//! (reserved opcodes), Autobahn's echo server sometimes aborts the
//! connection before its echo leaves, which Autobahn grades NON-STRICT
//! instead of OK. It happens directly too, and through nginx: a control run
//! (2026-09-29) had nginx NON-STRICT on 4.1.5 and 4.2.5 in one round and the
//! direct connection NON-STRICT on the same cases in another. There, OK and
//! NON-STRICT may differ; nothing may be FAILED anywhere.

mod common;

use std::{
    net::{SocketAddr, TcpListener as StdListener},
    path::Path,
    process::Command,
    sync::Arc,
    time::Duration,
};

use caph_codec::json::{self, Value};
use caph_proxy::{Shared, accept_loop};
use common::{block_on, run};
use tokio::{net::TcpListener, sync::watch};

const IMAGE: &str = "crossbario/autobahn-testsuite";

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn have_image() -> bool {
    Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn id(flag: &str) -> String {
    let out = Command::new("id").arg(flag).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

async fn proxy(upstream: u16) -> SocketAddr {
    // Autobahn's server insists that Host names its own port; the proxy
    // forwards the client's Host unless told otherwise.
    let caphfile = format!(
        "http://127.0.0.1:8080 {{\n  proxy 127.0.0.1:{upstream} {{\n    header_up Host 127.0.0.1:{upstream}\n  }}\n}}\n"
    );
    let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
    let shared = Shared::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(accept_loop(
        Arc::clone(&shared),
        listener,
        8080,
        false,
        stopped,
    ));
    addr
}

/// `case -> (behavior, behaviorClose)` for one agent of the report index.
fn outcomes(index: &Value, agent: &str) -> Vec<(String, String, String)> {
    let cases = index
        .get(agent)
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("no results for {agent}"));
    cases
        .iter()
        .map(|(case, result)| {
            let field = |name| {
                result
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_owned()
            };
            (case.clone(), field("behavior"), field("behaviorClose"))
        })
        .collect()
}

#[test]
fn websocket_tunnels_pass_autobahn_transparently() {
    if !common::have("docker", "version") || !have_image() {
        common::skip(&format!("no docker image {IMAGE} (docker pull {IMAGE})"));
        return;
    }
    let dir = Dir(std::env::temp_dir().join(format!("caph-autobahn-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(dir.0.join("reports")).unwrap();
    let user = format!("{}:{}", id("-u"), id("-g"));
    block_on(async {
        let echo_port = free_port();
        let name = format!("caph-autobahn-echo-{}", std::process::id());
        let started = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--network",
                "host",
                "--name",
                &name,
                IMAGE,
            ])
            .args(["wstest", "-m", "echoserver", "-w"])
            .arg(format!("ws://127.0.0.1:{echo_port}"))
            .output()
            .unwrap();
        assert!(started.status.success(), "{started:?}");
        let _echo = Container(name);
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", echo_port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let addr = proxy(echo_port).await;

        let config = format!(
            r#"{{"outdir": "/work/reports", "servers": [
                {{"agent": "direct", "url": "ws://127.0.0.1:{echo_port}"}},
                {{"agent": "caph", "url": "ws://127.0.0.1:{}"}}],
              "cases": ["*"], "exclude-cases": ["9.*", "12.*", "13.*"],
              "exclude-agent-cases": {{}}}}"#,
            addr.port()
        );
        std::fs::write(dir.0.join("fuzzingclient.json"), config).unwrap();
        let mut fuzz = Command::new("docker");
        fuzz.args(["run", "--rm", "--network", "host", "--user", &user, "-v"])
            .arg(format!("{}:/work", dir.0.display()))
            .args([IMAGE, "wstest", "-m", "fuzzingclient", "-s"])
            .arg("/work/fuzzingclient.json");
        let output = tokio::time::timeout(Duration::from_secs(900), run(fuzz))
            .await
            .expect("the fuzzing client finished");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    });

    let index = std::fs::read_to_string(dir.0.join("reports/index.json")).unwrap();
    let index = json::parse(&index).unwrap();
    let direct = outcomes(&index, "direct");
    let proxied = outcomes(&index, "caph");
    assert!(proxied.len() > 200, "only {} cases ran", proxied.len());
    let mut differences = Vec::new();
    // The echo server's own nondeterminism (see the module doc).
    let flaky = |case: &str, a: &str, b: &str| {
        (case.starts_with("3.") || case.starts_with("4."))
            && [a, b].iter().all(|x| matches!(*x, "OK" | "NON-STRICT"))
    };
    for (case, behavior, close) in &proxied {
        let same = direct
            .iter()
            .find(|(c, ..)| c == case)
            .is_some_and(|(_, b, c)| (b == behavior || flaky(case, b, behavior)) && c == close);
        if !same || behavior == "FAILED" || close == "FAILED" {
            let seen = direct.iter().find(|(c, ..)| c == case);
            differences.push(format!(
                "{case}: through caph {behavior}/{close}, directly {seen:?}"
            ));
        }
    }
    if !differences.is_empty() {
        let reports = dir.0.join("reports");
        std::mem::forget(dir); // keep the HTML reports for a look
        panic!(
            "{} cases differ (reports in {}):\n{}",
            differences.len(),
            Path::new(&reports).display(),
            differences.join("\n")
        );
    }
}
