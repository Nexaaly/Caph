//! Process and access logging.
//!
//! Lines go to stderr (journald under systemd) from one writer thread fed by a
//! bounded queue. The request path never blocks on logging: when the queue is
//! full a line is dropped and counted, and the count is reported later. If the
//! writer thread ever dies, lines are written directly instead of lost. Use
//! the `error!`, `warn!`, `info!` and `debug!` macros from this crate.

use std::{
    fmt,
    io::Write as _,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    time::SystemTime,
};

use caph_codec::{json, time::rfc3339_millis};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    pub fn parse(text: &str) -> Option<Level> {
        Some(match text {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            _ => return None,
        })
    }
}

struct Logger {
    queue: SyncSender<String>,
    level: AtomicU8,
    dropped: AtomicU64,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Starts the writer thread. Calling it again only changes the level.
pub fn init(level: Level) {
    let logger = LOGGER.get_or_init(|| {
        let (queue, lines) = mpsc::sync_channel::<String>(16 * 1024);
        std::thread::Builder::new()
            .name("caph-log".into())
            .spawn(move || {
                let stderr = std::io::stderr();
                let mut out = std::io::BufWriter::new(stderr.lock());
                while let Ok(line) = lines.recv() {
                    let _ = out.write_all(line.as_bytes());
                    // Flush once the queue is drained, not per line.
                    while let Ok(line) = lines.try_recv() {
                        let _ = out.write_all(line.as_bytes());
                    }
                    let _ = out.flush();
                }
            })
            .expect("spawn log writer");
        Logger {
            queue,
            level: AtomicU8::new(level as u8),
            dropped: AtomicU64::new(0),
        }
    });
    logger.level.store(level as u8, Ordering::Relaxed);
}

/// Changes the level of a running process (the admin socket's
/// `POST /log-level/<level>`).
pub fn set_level(level: Level) {
    if let Some(logger) = LOGGER.get() {
        logger.level.store(level as u8, Ordering::Relaxed);
    }
}

pub fn level() -> Level {
    match LOGGER
        .get()
        .map_or(Level::Info as u8, |l| l.level.load(Ordering::Relaxed))
    {
        0 => Level::Error,
        1 => Level::Warn,
        2 => Level::Info,
        _ => Level::Debug,
    }
}

pub fn enabled(level: Level) -> bool {
    LOGGER
        .get()
        .is_some_and(|l| level as u8 <= l.level.load(Ordering::Relaxed))
}

fn emit(line: String) {
    let Some(logger) = LOGGER.get() else {
        // Before init (tests, early startup): write synchronously.
        eprint!("{line}");
        return;
    };
    match logger.queue.try_send(line) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            logger.dropped.fetch_add(1, Ordering::Relaxed);
        }
        // The writer thread is gone (it cannot panic on write errors, but
        // nothing else guarantees it lives): write directly rather than
        // lose every line from now on.
        Err(TrySendError::Disconnected(line)) => eprint!("{line}"),
    }
}

/// Lines dropped because the queue was full since the last call.
pub fn take_dropped() -> u64 {
    LOGGER
        .get()
        .map_or(0, |l| l.dropped.swap(0, Ordering::Relaxed))
}

/// Backend of the logging macros.
pub fn log(level: Level, args: fmt::Arguments<'_>) {
    if LOGGER.get().is_some() && !enabled(level) {
        return;
    }
    emit(format!(
        "{} {:5} {}\n",
        rfc3339_millis(SystemTime::now()),
        level.as_str(),
        args
    ));
}

/// Whether access lines are written: the `access_log` option, separate from
/// the log level so `log-level warn` does not silence them.
static ACCESS: AtomicBool = AtomicBool::new(true);

pub fn set_access_log(enabled: bool) {
    ACCESS.store(enabled, Ordering::Relaxed);
}

/// Whether access lines are written, so callers skip building a record.
pub fn access_enabled() -> bool {
    ACCESS.load(Ordering::Relaxed)
}

/// One finished request, written as a JSON line.
pub struct Access<'a> {
    pub remote: &'a str,
    pub method: &'a [u8],
    pub host: &'a str,
    /// The request target with query values masked ([`redact_query`]).
    pub path: &'a str,
    /// `HTTP/1.1`, `HTTP/2` or `HTTP/3`.
    pub protocol: &'a str,
    pub user_agent: Option<&'a str>,
    /// Only the referring origin (`https://example.com`), never its path.
    pub referer: Option<&'a str>,
    pub status: u16,
    pub bytes_out: u64,
    pub duration_ms: f64,
    pub site: &'a str,
    pub upstream: Option<&'a str>,
}

/// A request target for the log with each query value replaced by `…`:
/// queries carry tokens (password resets, magic links, API keys), which do
/// not belong in logs; the names still show what was asked.
pub fn redact_query(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_owned();
    };
    let mut out = String::with_capacity(target.len());
    out.push_str(path);
    out.push('?');
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((name, _)) => {
                out.push_str(name);
                out.push_str("=…");
            }
            None => out.push_str(pair),
        }
    }
    out
}

/// The origin (`scheme://host[:port]`) of a Referer value, if it has one.
pub fn referer_origin(value: &str) -> Option<&str> {
    let scheme_end = value.find("://")?;
    let rest = &value[scheme_end + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (end > 0).then(|| &value[..scheme_end + 3 + end])
}

pub fn access(record: &Access<'_>) {
    if !ACCESS.load(Ordering::Relaxed) {
        return;
    }
    let mut line = String::with_capacity(256);
    line.push_str("{\"ts\":");
    let _ = json::write_string(&mut line, &rfc3339_millis(SystemTime::now()));
    line.push_str(",\"remote\":");
    let _ = json::write_string(&mut line, record.remote);
    line.push_str(",\"method\":");
    let _ = json::write_string(&mut line, &String::from_utf8_lossy(record.method));
    line.push_str(",\"host\":");
    let _ = json::write_string(&mut line, record.host);
    line.push_str(",\"path\":");
    let _ = json::write_string(&mut line, record.path);
    line.push_str(",\"proto\":");
    let _ = json::write_string(&mut line, record.protocol);
    let _ = fmt::Write::write_fmt(
        &mut line,
        format_args!(
            ",\"status\":{},\"bytes\":{},\"ms\":{:.3},\"site\":",
            record.status, record.bytes_out, record.duration_ms
        ),
    );
    let _ = json::write_string(&mut line, record.site);
    if let Some(upstream) = record.upstream {
        line.push_str(",\"upstream\":");
        let _ = json::write_string(&mut line, upstream);
    }
    if let Some(agent) = record.user_agent {
        line.push_str(",\"ua\":");
        let _ = json::write_string(&mut line, agent);
    }
    if let Some(referer) = record.referer {
        line.push_str(",\"referer\":");
        let _ = json::write_string(&mut line, referer);
    }
    line.push_str("}\n");
    emit(line);
}

#[macro_export]
macro_rules! error { ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Error, format_args!($($arg)*)) } }
#[macro_export]
macro_rules! warn { ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Warn, format_args!($($arg)*)) } }
#[macro_export]
macro_rules! info { ($($arg:tt)*) => { $crate::log::log($crate::log::Level::Info, format_args!($($arg)*)) } }
#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => {
        if $crate::log::enabled($crate::log::Level::Debug) {
            $crate::log::log($crate::log::Level::Debug, format_args!($($arg)*))
        }
    }
}

#[cfg(test)]
mod access_tests {
    use super::*;

    #[test]
    fn query_values_never_reach_the_log() {
        assert_eq!(
            redact_query("/reset?token=s3cr3t&lang=da&flag"),
            "/reset?token=…&lang=…&flag"
        );
        assert_eq!(redact_query("/plain"), "/plain");
    }

    #[test]
    fn only_the_referring_origin_is_kept() {
        assert_eq!(
            referer_origin("https://shop.test:8443/cart?id=7#x"),
            Some("https://shop.test:8443")
        );
        assert_eq!(referer_origin("https://a.test"), Some("https://a.test"));
        assert_eq!(referer_origin("not a url"), None);
    }
}
