//! Supervision end to end: a listener's accept loop that panics is restarted
//! on the same bound socket, so the port keeps answering, and the crash is
//! visible in the task registry.

use std::{net::TcpListener as StdListener, time::Duration};

use caph_http::io::{read_buf, write_all};
use caph_obs::tasks::{self, State};
use caph_proxy::{Listeners, Shared};
use tokio::net::TcpStream;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn get(port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    write_all(
        &mut stream,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut reply = Vec::new();
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_secs(5), read_buf(&mut stream, &mut reply)).await
    {
        if n == 0 {
            break;
        }
    }
    String::from_utf8_lossy(&reply).into_owned()
}

fn task(name: &str) -> tasks::TaskStat {
    tasks::snapshot()
        .into_iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("no task {name}"))
}

#[test]
fn a_crashed_accept_loop_is_restarted_on_the_same_port() {
    let port = free_port();
    let caphfile = format!("{{\n  http_port {port}\n}}\n:{port} {{\n  respond \"alive\"\n}}\n");
    block_on(async {
        let config = caph_config::load_str("Caphfile", &caphfile, &|_| None).unwrap();
        let shared = Shared::new(config).unwrap();
        let mut listeners = Listeners::default();
        listeners.reconcile(&shared).await.unwrap();
        let name = format!("accept :{port}");
        assert!(get(port).await.ends_with("alive"));

        // The loop panics at its next beat, which follows the next accept.
        assert!(tasks::inject_panic(&name));
        assert!(get(port).await.ends_with("alive"), "the triggering request");
        // The socket stays bound while the loop restarts (1 s backoff): new
        // connections wait in the listen backlog and are then served.
        assert!(
            get(port).await.ends_with("alive"),
            "served after the restart"
        );
        let stat = task(&name);
        assert_eq!((stat.state, stat.restarts), (State::Running, 1));
        assert!(
            stat.last_crash
                .unwrap()
                .1
                .contains("injected panic in task accept"),
            "the crash message is kept"
        );

        // A stopped listener ends supervision (no restart) and leaves the
        // registry.
        listeners.stop_all();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(tasks::snapshot().iter().all(|t| t.name != name));
    });
}
