//! The `caph` binary: CLI, runtime setup, signals, reload and shutdown.
//!
//! The main loop owns the listeners and applies reloads that arrive from
//! SIGHUP or the admin socket. SIGTERM or SIGINT starts a graceful shutdown:
//! stop accepting, let in-flight requests finish (up to `timeouts.grace`),
//! then exit.
//!
//! Every long-lived background task runs supervised (restarted after a
//! panic) with a heartbeat; `watchdog` reports stuck tasks and expiring
//! certificates and keeps systemd's watchdog fed only while all is well.

#[cfg(feature = "idle-profile")]
mod idle_profile;
#[cfg(all(feature = "idle-profile", not(test)))]
#[global_allocator]
static PROFILE_ALLOCATOR: idle_profile::Counted = idle_profile::Counted;

mod admin;
mod alerts;
mod cli;
mod commands;
mod completion;
mod dnscheck;
mod handover;
mod memory;
mod notify;
mod status;
mod watchdog;

use std::{
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use caph_config::Config;
use caph_obs::log::Level;
use caph_proxy::{
    Listeners, Shared,
    supervise::{LOOP_BUDGET, supervise},
    workers::Workers,
};
use cli::Command;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{mpsc, watch},
};

fn main() -> ExitCode {
    #[cfg(feature = "idle-profile")]
    if std::env::var_os("CAPH_IDLE_PROFILE").is_some() {
        idle_profile::start();
    }
    let command = match cli::parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("caph: {message}\n\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    completion::automatic(&command);
    match command {
        Command::Run { config } => {
            let path = cli::config_path(config);
            let inherited = match handover::receive() {
                Ok(inherited) => inherited,
                Err(e) => {
                    eprintln!("invalid handover: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match caph_config::load_file(&path) {
                Ok(config) => serve(config, Some(path), inherited),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        Command::Proxy { from, to } => {
            let source = format!("{from} {{\n    reverseProxy {}\n}}\n", to.join(", "));
            match caph_config::load_str("command line", &source, &|_| None) {
                Ok(config) => serve(config, None, None),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        other => commands::run(other),
    }
}

fn serve(
    config: Config,
    config_path: Option<PathBuf>,
    inherited: Option<handover::Received>,
) -> ExitCode {
    // Small pooled allocations would otherwise retain or re-promote whole
    // huge pages on THP=always hosts, defeating reclaim after a burst.
    // Set the per-process policy before the logger and worker threads start.
    if let Err(e) = caph_sys::disable_transparent_huge_pages() {
        eprintln!("caph: could not disable transparent huge pages: {e}");
    }
    let level = std::env::var("CAPH_LOG")
        .ok()
        .and_then(|l| Level::parse(&l))
        .unwrap_or(Level::Info);
    caph_obs::log::init(level);
    // Panics go through the logger with a backtrace and are counted.
    caph_obs::trace::install_panic_hook();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("caph")
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("caph: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config, config_path, inherited)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            caph_obs::error!("{message}");
            // Give the log writer a moment to flush before exiting.
            std::thread::sleep(Duration::from_millis(50));
            ExitCode::FAILURE
        }
    }
}

/// Heartbeat budget of the ACME manager: it wakes at least hourly, and one
/// issuance can take minutes.
const ACME_BUDGET: Duration = Duration::from_secs(2 * 60 * 60);

async fn run(
    config: Config,
    config_path: Option<PathBuf>,
    inherited: Option<handover::Received>,
) -> Result<(), String> {
    let admin_path = config.global.admin.clone();
    // Every client and upstream connection is a descriptor; the automatic
    // max_connections is derived from the limit, so raise it first.
    match caph_sys::raise_open_files_limit() {
        Ok(limit) => caph_obs::debug!("open-file limit: {limit}"),
        Err(e) => caph_obs::warn!("could not raise the open-file limit: {e}"),
    }
    let shared = Shared::new(config)?;
    if let Some(path) = &config_path {
        shared.set_config_path(path.clone());
    }
    if inherited.is_some() {
        shared.mark_upgraded();
    }
    // Alerts listen before anything can go wrong, and the previous process
    // is checked for an unclean exit first thing.
    let alert_wake = Arc::new(tokio::sync::Notify::new());
    {
        let wake = Arc::clone(&alert_wake);
        caph_obs::alert::listen(Box::new(move || wake.notify_one()));
    }
    let state_dir = shared
        .current()
        .config
        .global
        .acme
        .storage
        .clone()
        .unwrap_or_else(caph_acme::Storage::default_root);
    if let Some(report) = alerts::mark_running(&state_dir, inherited.is_some()) {
        caph_obs::warn!("{report}");
        caph_obs::alert::event("unclean exit", &report);
    }
    let caps = shared.admission.caps(&shared.current().config.global);
    caph_obs::info!(
        "accepting up to {} connections, {} per client",
        caps.total,
        caps.per_client
            .map_or_else(|| "unlimited".to_owned(), |n| n.to_string())
    );
    // Background tasks run supervised: a panic restarts them (with backoff)
    // instead of silently ending upstream refresh or certificate renewal.
    {
        let upstreams = Arc::clone(&shared.upstreams);
        supervise("upstreams", LOOP_BUDGET, move |beat| {
            Arc::clone(&upstreams).maintain(beat)
        });
        let checks = Arc::clone(&shared.checks);
        supervise("health checks", LOOP_BUDGET, move |beat| {
            Arc::clone(&checks).run(beat)
        });
        let admission = Arc::clone(&shared.admission);
        supervise("memory reclaim", LOOP_BUDGET, move |beat| {
            memory::run(Arc::clone(&admission), beat)
        });
        let acme = Arc::clone(&shared.acme);
        supervise("acme", ACME_BUDGET, move |beat| Arc::clone(&acme).run(beat));
        // `acme_dns`: the delegated zone, and the readiness of each domain's
        // record chain (both idle without it).
        let dns = Arc::clone(&shared);
        supervise("dns", LOOP_BUDGET, move |beat| {
            caph_proxy::dns::run(Arc::clone(&dns), beat)
        });
        let probe = Arc::clone(&shared);
        supervise("acme dns probe", LOOP_BUDGET, move |beat| {
            let listener = Arc::clone(&probe);
            caph_acme::dns01::run(Arc::clone(&probe.acme), beat, move || {
                caph_proxy::dns::answering(&listener)
            })
        });
        let alerting = Arc::clone(&shared);
        supervise("alerts", LOOP_BUDGET, move |beat| {
            alerts::run(Arc::clone(&alerting), beat, Arc::clone(&alert_wake))
        });
    }

    // One worker per core owns its connections (caph_proxy::workers); this
    // runtime keeps the control tasks and QUIC.
    let worker_count = inherited
        .as_ref()
        .map_or_else(Workers::default_count, |i| i.sockets.workers);
    let workers =
        Workers::start(worker_count).map_err(|e| format!("cannot start worker threads: {e}"))?;
    caph_obs::info!("{} worker threads", workers.len());
    let workers = Arc::new(workers);
    let mut listeners = Listeners::with_workers(Arc::clone(&workers));
    let (quic_gate_tx, quic_gate_rx) = watch::channel(inherited.is_none());
    listeners.gate_quic(quic_gate_rx);
    let mut inherited_signals = None;
    let inherited_admin = if let Some(inherited) = inherited {
        let handover::Received {
            sockets,
            admin,
            ready,
            activate,
        } = inherited;
        listeners
            .reconcile_inherited(&shared, sockets)
            .await
            .map_err(|e| format!("cannot adopt sockets: {e}"))?;
        inherited_signals = Some((ready, activate));
        Some(admin)
    } else {
        listeners
            .reconcile(&shared)
            .await
            .map_err(|e| format!("cannot bind {e}"))?;
        None
    };

    let (control_tx, mut control_rx) = mpsc::channel::<admin::ControlRequest>(4);
    let admin_listener = match inherited_admin {
        Some(fd) => {
            let listener = std::os::unix::net::UnixListener::from(fd);
            if listener
                .local_addr()
                .map_err(|e| e.to_string())?
                .as_pathname()
                != Some(admin_path.as_path())
            {
                return Err("inherited admin socket path mismatch".into());
            }
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            Some(tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?)
        }
        None => match admin::listen(&admin_path) {
            Ok(listener) => Some(listener),
            Err(e) => {
                caph_obs::warn!("admin socket {} unavailable: {e}", admin_path.display());
                None
            }
        },
    };
    let (admin_stop, admin_stopped) = watch::channel(false);
    let mut admin_handle = None;
    let mut admin_fd = None;
    if let Some(listener) = admin_listener {
        let (listener, shared) = (Arc::new(listener), Arc::clone(&shared));
        admin_fd = Some(listener.as_raw_fd());
        admin_handle = Some(supervise("admin", LOOP_BUDGET, move |beat| {
            admin::serve(
                Arc::clone(&listener),
                Arc::clone(&shared),
                control_tx.clone(),
                admin_stopped.clone(),
                beat,
            )
        }));
    }

    {
        let shared = Arc::clone(&shared);
        supervise("watchdog", LOOP_BUDGET, move |beat| {
            watchdog::run(Arc::clone(&shared), beat)
        });
    }

    let mut hangup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    caph_obs::info!("caph {} started", env!("CARGO_PKG_VERSION"));
    if let Some((mut ready, mut activate)) = inherited_signals {
        // TCP accept loops and the admin endpoint are live. UDP starts only
        // after the old endpoint has stopped reading the shared socket.
        // Keep the blocking activation pipe wait off the async control runtime.
        tokio::task::spawn_blocking(move || handover::ready_and_wait(&mut ready, &mut activate))
            .await
            .map_err(|e| format!("handover activation task failed: {e}"))?
            .map_err(|e| format!("handover activation failed: {e}"))?;
        quic_gate_tx.send_replace(true);
    }
    // Listeners are bound: systemd (Type=notify) may consider us started.
    notify::notify("READY=1");

    let mut upgraded = false;
    let mut handover_error: Option<String> = None;
    loop {
        use caph_http::io::{Either, race};
        let event = race(
            race(hangup.recv(), control_rx.recv()),
            race(terminate.recv(), interrupt.recv()),
        )
        .await;
        match event {
            Either::Left(Either::Left(_)) => {
                if let Err(message) = reload(&shared, &mut listeners, config_path.as_deref()).await
                {
                    caph_obs::error!("reload failed, keeping the running config: {message}");
                }
            }
            Either::Left(Either::Right(Some(admin::ControlRequest::Reload(reply)))) => {
                let _ = reply.send(reload(&shared, &mut listeners, config_path.as_deref()).await);
            }
            Either::Left(Either::Right(Some(admin::ControlRequest::Upgrade(
                binary,
                reply,
                written,
            )))) => {
                let result = upgrade_prepare(
                    config_path.as_deref(),
                    binary.as_deref(),
                    &listeners,
                    admin_fd,
                    workers.len(),
                )
                .await;
                match result {
                    Ok(pending) => {
                        let pid = pending.child.id();
                        if std::env::var_os("NOTIFY_SOCKET").is_some()
                            && !notify::notify(&format!("MAINPID={pid}"))
                        {
                            pending.abort();
                            // The replacement wrote its own running marker before
                            // becoming ready; restore ours since we continue running.
                            alerts::mark_running(&state_dir, true);
                            let _ = reply.send(Err(
                                "could not notify systemd of the replacement PID".into(),
                            ));
                            continue;
                        }
                        shared.begin_shutdown();
                        listeners.stop_for_handover().await;
                        match pending.activate() {
                            Ok(pid) => {
                                upgraded = true;
                                let _ = reply.send(Ok(pid));
                                let _ = tokio::time::timeout(Duration::from_secs(2), written).await;
                                break;
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e.clone()));
                                let _ = tokio::time::timeout(Duration::from_secs(2), written).await;
                                handover_error = Some(format!("handover activation failed: {e}"));
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        // A replacement that failed may have written its
                        // marker before it was stopped: this process runs on.
                        alerts::mark_running(&state_dir, true);
                        let _ = reply.send(Err(e));
                    }
                }
            }
            Either::Left(Either::Right(None)) => {}
            Either::Right(_) => break,
        }
    }

    let grace = shared.current().config.global.timeouts.grace;
    caph_obs::info!(
        "shutting down; waiting up to {}s for {} connections",
        grace.as_secs(),
        shared.connections.load(Ordering::Relaxed)
    );
    if !upgraded && handover_error.is_none() {
        notify::notify("STOPPING=1");
    }
    shared.begin_shutdown();
    listeners.stop_all();
    admin_stop.send_replace(true);
    if let Some(handle) = admin_handle {
        let _ = handle.await;
    }
    let started = Instant::now();
    while shared.connections.load(Ordering::Relaxed) > 0 && started.elapsed() < grace {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Stops the worker threads (after the drain) and waits for them.
    drop(listeners);
    drop(workers);
    if !upgraded && handover_error.is_none() {
        let _ = std::fs::remove_file(&admin_path);
        alerts::mark_stopped(&state_dir);
    }
    if let Some(err) = handover_error {
        return Err(err);
    }
    Ok(())
}

async fn upgrade_prepare(
    config: Option<&Path>,
    binary: Option<&Path>,
    listeners: &Listeners,
    admin_fd: Option<std::os::fd::RawFd>,
    workers: usize,
) -> Result<handover::Pending, String> {
    let config = config
        .ok_or("started without a Caphfile; cannot upgrade")?
        .to_path_buf();
    let admin_fd = admin_fd.ok_or("admin socket unavailable; cannot upgrade")?;
    let binary = match binary {
        Some(path) => path.to_path_buf(),
        None => handover::started_binary()?,
    };
    let sockets = listeners
        .socket_fds()
        .into_iter()
        .map(|(port, worker, fd)| handover::SocketFd {
            port,
            fd,
            kind: worker.map_or(handover::SocketKind::Udp, handover::SocketKind::Tcp),
        })
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut pending = handover::start(&binary, &config, workers, admin_fd, sockets)?;
        pending.wait_ready()?;
        Ok(pending)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Reloads the Caphfile and records the outcome for `status`.
async fn reload(
    shared: &Arc<Shared>,
    listeners: &mut Listeners,
    path: Option<&Path>,
) -> Result<u64, String> {
    let result = reload_from(shared, listeners, path).await;
    shared.record_reload(&result);
    result
}

async fn reload_from(
    shared: &Arc<Shared>,
    listeners: &mut Listeners,
    path: Option<&Path>,
) -> Result<u64, String> {
    let Some(path) = path.map(Path::to_path_buf) else {
        return Err("started without a Caphfile; nothing to reload".into());
    };
    // Reading the file blocks: keep it off the async workers.
    let config = tokio::task::spawn_blocking(move || caph_config::load_file(&path))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    // Binds first, then swaps: any failure keeps the running config and ports.
    let generation = listeners.reload(shared, config).await?;
    caph_obs::info!("reloaded config (generation {generation})");
    Ok(generation)
}
