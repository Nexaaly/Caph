//! The admin API on a Unix socket (never TCP: a local socket cannot be reached
//! cross-origin, which is how Caddy's admin port was attacked).
//!
//! `POST /reload` reloads the Caphfile; `POST /upgrade/<hex-path>` hands the
//! binary path to the main loop; `GET /status` reports JSON (including
//! the failure signatures seen and panics); `POST /log-level/<level>` changes
//! the log level of the running process; `POST /renew/<name>` renews an
//! automatic certificate now. The socket is created with mode
//! 0600, so only the service user can use it.

use std::{
    fs::DirBuilder,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixStream as StdUnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use caph_codec::json::Value;
use caph_http::{
    buf::RecvBuf,
    h1::{Limits, RequestHead},
    io::write_all,
};
use caph_obs::tasks::Heartbeat;
use caph_proxy::{Shared, supervise::TICK};
use tokio::{
    net::UnixListener,
    sync::{Semaphore, mpsc, oneshot, watch},
};

/// Maximum concurrent requests handled on the admin socket.
const MAX_CONCURRENT_REQUESTS: usize = 16;
/// Bound for writing a reply back to an admin client.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// A reload request from the admin socket to the main loop, which owns the
/// listeners. The reply is the new generation or an error message.
pub enum ControlRequest {
    Reload(oneshot::Sender<Result<u64, String>>),
    Upgrade(
        Option<PathBuf>,
        oneshot::Sender<Result<u32, String>>,
        oneshot::Receiver<()>,
    ),
}

pub fn listen(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        // Create missing runtime directories privately so the socket is not
        // exposed before permissions are tightened.
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    // A stale socket from a previous run would make bind fail.
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn peer_allowed(peer_uid: u32, our_uid: u32) -> bool {
    peer_uid == our_uid || peer_uid == 0
}

/// Serves admin requests. Runs under supervision: `listener` is shared so a
/// restart keeps the socket.
pub async fn serve(
    listener: Arc<UnixListener>,
    shared: Arc<Shared>,
    requests: mpsc::Sender<ControlRequest>,
    mut stop: watch::Receiver<bool>,
    beat: Heartbeat,
) {
    use caph_http::io::{Either, race};
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    loop {
        beat.beat();
        if *stop.borrow() {
            return;
        }
        // Cancel safety: `accept` is cancel-safe.
        let accepted = race(
            listener.accept(),
            race(until_set(&mut stop), tokio::time::sleep(TICK)),
        )
        .await;
        let mut stream = match accepted {
            Either::Left(Ok((stream, _))) => stream,
            Either::Left(Err(e)) => {
                // Out of file descriptors: back off instead of spinning.
                caph_obs::warn!("admin socket accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Either::Right(Either::Left(())) => return,
            Either::Right(Either::Right(())) => continue, // heartbeat tick
        };
        // Defense in depth against any bind-to-chmod race on a shared parent
        // directory: verify the connecting peer's kernel UID via SO_PEERCRED.
        let our_uid = caph_sys::effective_user_id();
        match caph_sys::peer_user_id(stream.as_raw_fd()) {
            Ok(uid) if peer_allowed(uid, our_uid) => {}
            Ok(uid) => {
                caph_obs::warn!("admin socket: rejected connection from uid {uid}");
                continue;
            }
            Err(e) => {
                caph_obs::warn!("admin socket: rejected peer without credentials: {e}");
                continue;
            }
        }
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            caph_obs::warn!("admin socket: too many concurrent requests; rejecting connection");
            continue;
        };
        let (shared, requests) = (Arc::clone(&shared), requests.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut buf = RecvBuf::default();
            let mut head = RequestHead::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                match head.parse(buf.as_slice(), &Limits::default()) {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(_) => return,
                }
                match tokio::time::timeout_at(deadline, buf.read_from(&mut stream)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                    Ok(Ok(_)) => {}
                }
            }
            let mut upgrade_done = None;
            let (status, body) = match (head.method(), head.target()) {
                (b"POST", b"/reload") => {
                    let (reply, answer) = oneshot::channel();
                    if requests.send(ControlRequest::Reload(reply)).await.is_err() {
                        (503, error("shutting down"))
                    } else {
                        match answer.await {
                            Ok(Ok(generation)) => (
                                200,
                                Value::Object(vec![(
                                    "generation".into(),
                                    Value::number(generation),
                                )]),
                            ),
                            Ok(Err(message)) => (400, error(&message)),
                            Err(_) => (503, error("shutting down")),
                        }
                    }
                }
                (b"POST", target) if target == b"/upgrade" || target.starts_with(b"/upgrade/") => {
                    let binary = if target == b"/upgrade" {
                        Ok(None)
                    } else {
                        std::str::from_utf8(&target[b"/upgrade/".len()..])
                            .map_err(|_| "bad binary path")
                            .and_then(crate::handover::decode_path)
                            .map(Some)
                    };
                    match binary {
                        Err(message) => (400, error(message)),
                        Ok(binary) => {
                            let (reply, answer) = oneshot::channel();
                            let (done, written) = oneshot::channel();
                            upgrade_done = Some(done);
                            if requests
                                .send(ControlRequest::Upgrade(binary, reply, written))
                                .await
                                .is_err()
                            {
                                (503, error("shutting down"))
                            } else {
                                match answer.await {
                                    Ok(Ok(pid)) => (
                                        200,
                                        Value::Object(vec![(
                                            "pid".into(),
                                            Value::number(u64::from(pid)),
                                        )]),
                                    ),
                                    Ok(Err(message)) => (400, error(&message)),
                                    Err(_) => (503, error("shutting down")),
                                }
                            }
                        }
                    }
                }
                (b"GET", b"/status") => {
                    // Status re-reads the Caphfile to compare it with what
                    // runs: file I/O, so off the async workers.
                    let shared = Arc::clone(&shared);
                    match tokio::task::spawn_blocking(move || crate::status::report(&shared)).await
                    {
                        Ok(report) => (200, report),
                        Err(_) => (500, error("status report failed")),
                    }
                }
                (b"POST", target) if target.starts_with(b"/log-level/") => {
                    let name =
                        String::from_utf8_lossy(&target[b"/log-level/".len()..]).into_owned();
                    match caph_obs::log::Level::parse(&name) {
                        Some(level) => {
                            caph_obs::log::set_level(level);
                            caph_obs::info!("log level set to {name} (admin socket)");
                            (
                                200,
                                Value::Object(vec![("log_level".into(), Value::string(name))]),
                            )
                        }
                        None => (400, error("level must be error, warn, info or debug")),
                    }
                }
                (b"POST", b"/alert/test") => match crate::alerts::test(&shared).await {
                    Ok((target, status)) => (
                        200,
                        Value::Object(vec![
                            ("sent_to".into(), Value::string(target)),
                            ("status".into(), Value::number(status)),
                        ]),
                    ),
                    Err(message) => (502, error(&message)),
                },
                (b"POST", target) if target.starts_with(b"/renew/") => {
                    let name = String::from_utf8_lossy(&target[b"/renew/".len()..]).into_owned();
                    if shared.acme.renew_now(&name) {
                        caph_obs::info!("acme: renewal of {name} requested (admin socket)");
                        (
                            200,
                            Value::Object(vec![("renewing".into(), Value::string(name))]),
                        )
                    } else {
                        (404, error("no automatic certificate has that name"))
                    }
                }
                #[cfg(feature = "debug-panics")]
                (b"POST", target) if target.starts_with(b"/debug/panic/") => {
                    let name = String::from_utf8_lossy(&target[b"/debug/panic/".len()..])
                        .replace("%20", " ");
                    if caph_obs::tasks::inject_panic(&name) {
                        caph_obs::warn!("injecting a panic into task {name} (debug build)");
                        (
                            200,
                            Value::Object(vec![("panicking".into(), Value::string(name))]),
                        )
                    } else {
                        (404, error("no task has that name"))
                    }
                }
                _ => (404, error("not found")),
            };
            let body = format!("{body}\n");
            let response = format!(
                "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                caph_http::status::reason(status),
                body.len()
            );
            let _ =
                tokio::time::timeout(WRITE_TIMEOUT, write_all(&mut stream, response.as_bytes()))
                    .await;
            if let Some(done) = upgrade_done {
                let _ = done.send(());
            }
        });
    }
}

async fn until_set(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

fn error(message: &str) -> Value {
    Value::Object(vec![("error".into(), Value::string(message))])
}

/// Client side for `caph reload`: blocking std I/O is fine here.
pub fn request_reload(socket: &Path) -> Result<String, String> {
    request(socket, "POST", "/reload")
}

/// One admin request (`caph reload`, `status`, `log-level`); returns the
/// JSON body, or the error body for a non-200 answer.
pub fn request(socket: &Path, method: &str, path: &str) -> Result<String, String> {
    let mut stream = StdUnixStream::connect(socket)
        .map_err(|e| format!("cannot reach caph at {}: {e}", socket.display()))?;
    let read_timeout = if path.starts_with("/upgrade") {
        // Exceeds the server's 15s preflight check + 15s readiness + 5s stop budget.
        Duration::from_secs(40)
    } else {
        Duration::from_secs(10)
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(read_timeout));
    stream
        .write_all(
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim().to_owned())
        .unwrap_or_default();
    if response.starts_with("HTTP/1.1 200") {
        Ok(body)
    } else {
        Err(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_uid_policy_allows_owner_and_root_only() {
        assert!(peer_allowed(1000, 1000));
        assert!(peer_allowed(0, 1000));
        assert!(!peer_allowed(1001, 1000));
        assert!(peer_allowed(0, 0));
        assert!(!peer_allowed(1000, 0));
    }

    #[test]
    fn listen_creates_private_parent_and_socket_permissions() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-admin-perm-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let sock = dir.join("admin.sock");
            let _listener = listen(&sock).unwrap();
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn serve_exits_immediately_when_stop_is_already_set() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("caph-admin-stop-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let sock = dir.join("admin.sock");
            let listener = Arc::new(listen(&sock).unwrap());
            let accept_check = Arc::clone(&listener);
            // Queue a pending connection before calling serve with stop=true.
            let _queued = tokio::net::UnixStream::connect(&sock).await.unwrap();
            let config = caph_config::load_str("G", "", &|_| None).unwrap();
            let shared = Shared::new(config).unwrap();
            let (tx, mut rx) = mpsc::channel(4);
            let (_stop_tx, stop_rx) = watch::channel(true);
            tokio::time::timeout(
                Duration::from_secs(1),
                serve(listener, shared, tx, stop_rx, Heartbeat::detached()),
            )
            .await
            .expect("serve must stop without accepting when stop is already true");
            assert!(rx.try_recv().is_err());
            let (_accepted, _) =
                tokio::time::timeout(Duration::from_secs(1), accept_check.accept())
                    .await
                    .expect("queued connection should remain unaccepted in backlog")
                    .expect("accepting queued connection should succeed");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
