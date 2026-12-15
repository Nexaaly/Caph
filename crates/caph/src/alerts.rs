//! Delivers alerts ([`caph_obs::alert`]) to the Caphfile's `alert` target.
//!
//! The policy keeps an alert meaningful and a flood one message:
//! - an event (every `Blame::Ours` anomaly, an unclean exit) is sent the
//!   first time at once, then at most once per [`REPEAT`] per key, as a
//!   summary saying how often it happened meanwhile;
//! - a raised condition (an upstream failing its health check, a DNS record
//!   chain that broke) is sent once it has held for [`SETTLE`], so a
//!   backend still starting after a reboot or a blip stays quiet, and its
//!   clear is sent once if the raise was.
//!
//! Messages wait in an outbox of at most [`OUTBOX`] and go out in order over
//! HTTPS with backoff. A target that rejects one outright (a 4xx other than
//! 408 or 429: a wrong URL or token) loses that message, and `status` says
//! why. The target is read per attempt, so a reload that adds or fixes it
//! takes effect without a restart.
//!
//! Each start also checks that the previous process left cleanly (a marker
//! in the state directory), so a crash, an out-of-memory kill, the systemd
//! watchdog or a power cut is reported once the server is back.

use std::{
    collections::{HashMap, VecDeque},
    os::unix::fs::DirBuilderExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use caph_acme::{client::HttpClient, manager::ca_client};
use caph_codec::json::Value;
use caph_config::{AlertFormat, AlertTarget};
use caph_obs::{
    alert::{Kind, Notice},
    tasks::Heartbeat,
};
use caph_proxy::Shared;
use tokio::sync::Notify;

/// The shortest time between two messages about the same event.
pub const REPEAT: Duration = Duration::from_secs(6 * 60 * 60);
/// How long a raised condition must hold before it is sent.
pub const SETTLE: Duration = Duration::from_secs(60);
/// Undelivered messages kept; older ones are dropped first.
const OUTBOX: usize = 64;
/// Keys remembered; beyond it new keys share one entry.
const MAX_KEYS: usize = 1024;
/// A message this old is dropped undelivered: it no longer helps anyone.
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Waits after a failed delivery, the last repeating.
const BACKOFF: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
];
/// Discord refuses longer content.
const DISCORD_MAX: usize = 1900;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Problem,
    Resolved,
    /// `caph alert-test`.
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub severity: Severity,
    pub key: String,
    pub text: String,
    pub at: SystemTime,
}

/// What was sent per key, to decide what to send next.
#[derive(Default)]
pub struct Policy {
    keys: HashMap<String, KeyState>,
}

#[derive(Default)]
struct KeyState {
    last_sent: Option<Instant>,
    /// Events since the last message about this key.
    repeats: u64,
    /// The latest text, for the summary or the raise.
    text: String,
    /// Since when a condition holds.
    raised: Option<Instant>,
    /// Whether its raise was sent, so its clear is.
    raise_sent: bool,
}

impl Policy {
    /// The message a notice calls for now, if any.
    pub fn admit(&mut self, notice: Notice, now: Instant) -> Option<Message> {
        let key = if self.keys.len() >= MAX_KEYS && !self.keys.contains_key(&notice.key) {
            "(other alerts)".to_owned()
        } else {
            notice.key
        };
        let state = self.keys.entry(key.clone()).or_default();
        let message = |severity, text: String| Message {
            severity,
            key: key.clone(),
            text,
            at: notice.at,
        };
        match notice.kind {
            Kind::Event => {
                if state
                    .last_sent
                    .is_some_and(|sent| now.duration_since(sent) < REPEAT)
                {
                    state.repeats += 1;
                    state.text = notice.text;
                    return None;
                }
                state.last_sent = Some(now);
                state.repeats = 0;
                Some(message(Severity::Problem, notice.text))
            }
            Kind::Raised => {
                // Sent by `due` once it has held for SETTLE.
                if state.raised.is_none() {
                    state.raised = Some(now);
                    state.text = notice.text;
                }
                None
            }
            Kind::Cleared => {
                state.raised = None;
                if !std::mem::take(&mut state.raise_sent) {
                    return None;
                }
                state.last_sent = Some(now);
                Some(message(Severity::Resolved, notice.text))
            }
        }
    }

    /// Conditions that have held for [`SETTLE`], and summaries of events
    /// that repeated since their last message once [`REPEAT`] has passed.
    pub fn due(&mut self, now: Instant) -> Vec<Message> {
        let mut due = Vec::new();
        for (key, state) in &mut self.keys {
            if let Some(since) = state.raised
                && !state.raise_sent
                && now.duration_since(since) >= SETTLE
            {
                state.raise_sent = true;
                state.last_sent = Some(now);
                due.push(Message {
                    severity: Severity::Problem,
                    key: key.clone(),
                    text: state.text.clone(),
                    at: SystemTime::now(),
                });
                continue;
            }
            let Some(sent) = state.last_sent else {
                continue;
            };
            if state.repeats == 0 || now.duration_since(sent) < REPEAT {
                continue;
            }
            let times = if state.repeats == 1 { "time" } else { "times" };
            due.push(Message {
                severity: Severity::Problem,
                key: key.clone(),
                text: format!(
                    "happened {} more {times} in the last {} hours; latest: {}",
                    state.repeats,
                    REPEAT.as_secs() / 3600,
                    state.text
                ),
                at: SystemTime::now(),
            });
            state.last_sent = Some(now);
            state.repeats = 0;
        }
        due.sort_by(|a, b| a.key.cmp(&b.key));
        due
    }
}

/// One HTTPS request: where it goes and its JSON body.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub body: String,
}

/// The request `target` expects for `message`, sent from `host`.
pub fn request(target: &AlertTarget, host: &str, message: &Message) -> Request {
    let (label, priority, tag) = match message.severity {
        Severity::Problem => ("problem", 4, "rotating_light"),
        Severity::Resolved => ("resolved", 3, "white_check_mark"),
        Severity::Info => ("info", 3, "information_source"),
    };
    let title = match message.severity {
        Severity::Resolved => format!("{host}: resolved: {}", message.key),
        _ => format!("{host}: {}", message.key),
    };
    let object = |fields: Vec<(&str, Value)>| {
        Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()).to_string()
    };
    match target.format {
        AlertFormat::Ntfy => {
            // Publishing as JSON goes to the server's root, with the topic
            // (the URL's last segment) in the body. A query (ntfy's `auth`
            // token) stays on the URL.
            let without_fragment = target.url.split('#').next().unwrap_or_default();
            let (path, query) = without_fragment
                .split_at(without_fragment.find('?').unwrap_or(without_fragment.len()));
            let (root, topic) = path.rsplit_once('/').unwrap_or((path, ""));
            Request {
                url: format!("{root}/{query}"),
                body: object(vec![
                    ("topic", Value::string(topic)),
                    ("title", Value::string(title)),
                    ("message", Value::string(message.text.clone())),
                    ("priority", Value::number(priority)),
                    ("tags", Value::Array(vec![Value::string(tag)])),
                ]),
            }
        }
        AlertFormat::Slack => Request {
            url: target.url.clone(),
            body: object(vec![(
                "text",
                Value::string(format!("*{title}*\n{}", message.text)),
            )]),
        },
        AlertFormat::Discord => {
            let mut content = format!("**{title}**\n{}", message.text);
            if content.len() > DISCORD_MAX {
                let mut end = DISCORD_MAX;
                while !content.is_char_boundary(end) {
                    end -= 1;
                }
                content.truncate(end);
                content.push('…');
            }
            Request {
                url: target.url.clone(),
                body: object(vec![("content", Value::string(content))]),
            }
        }
        AlertFormat::Json => Request {
            url: target.url.clone(),
            body: object(vec![
                ("host", Value::string(host)),
                ("severity", Value::string(label)),
                ("key", Value::string(message.key.clone())),
                ("title", Value::string(title)),
                ("message", Value::string(message.text.clone())),
                (
                    "time",
                    Value::string(caph_codec::time::rfc3339_millis(message.at)),
                ),
            ]),
        },
    }
}

/// Why a delivery failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Worth another try later: the network, a 5xx, 408 or 429.
    Retry(String),
    /// The target refused this message; retrying cannot help.
    Rejected(String),
}

/// Sends `message` once; the HTTP status on success.
pub async fn deliver(
    client: &HttpClient,
    target: &AlertTarget,
    host: &str,
    message: &Message,
) -> Result<u16, Failure> {
    let request = request(target, host, message);
    let response = client
        .request(
            "POST",
            &request.url,
            Some("application/json"),
            "*/*",
            request.body.as_bytes(),
        )
        .await
        // The client's error names the URL, whose path is a secret.
        .map_err(|e| Failure::Retry(e.replace(&request.url, &target.redacted())))?;
    match response.status {
        200..=299 => Ok(response.status),
        408 | 429 | 500..=599 => Err(Failure::Retry(format!("HTTP {}", response.status))),
        status => {
            let body = String::from_utf8_lossy(&response.body);
            let excerpt: String = body.chars().filter(|c| !c.is_control()).take(200).collect();
            Err(Failure::Rejected(format!("HTTP {status}: {excerpt}")))
        }
    }
}

/// Delivery counters for `status`.
#[derive(Default)]
struct Stats {
    sent: u64,
    retried: u64,
    rejected: u64,
    dropped: u64,
    queued: usize,
    last_sent: Option<SystemTime>,
    last_error: Option<String>,
}

static STATS: Mutex<Stats> = Mutex::new(Stats {
    sent: 0,
    retried: 0,
    rejected: 0,
    dropped: 0,
    queued: 0,
    last_sent: None,
    last_error: None,
});

fn stats() -> std::sync::MutexGuard<'static, Stats> {
    STATS.lock().unwrap_or_else(|p| p.into_inner())
}

/// The name alerts carry, so several servers can share a target.
pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "caph".to_owned())
}

/// Turns notices into messages and delivers them while the process runs.
pub async fn run(shared: Arc<Shared>, beat: Heartbeat, wake: Arc<Notify>) {
    use caph_http::io::race;
    let host = tokio::task::spawn_blocking(host_name)
        .await
        .unwrap_or_else(|_| "caph".to_owned());
    let mut policy = Policy::default();
    let mut outbox: VecDeque<Message> = VecDeque::new();
    let mut client: Option<HttpClient> = None;
    let mut failures = 0usize;
    let mut next_attempt = Instant::now();
    let mut last_target: Option<AlertTarget> = None;
    loop {
        beat.beat();
        let now = Instant::now();
        let target = shared.current().config.global.alert.clone();
        if target != last_target {
            // A reload that fixed the target should not sit out the old
            // one's backoff.
            failures = 0;
            next_attempt = now;
            last_target.clone_from(&target);
        }
        for notice in caph_obs::alert::drain() {
            if let Some(message) = policy.admit(notice, now) {
                outbox.push_back(message);
            }
        }
        outbox.extend(policy.due(now));
        if target.is_none() {
            // Nowhere to send: the log already has every one of these.
            outbox.clear();
        }
        let mut dropped = 0usize;
        if let Some(cutoff) = SystemTime::now().checked_sub(MAX_AGE) {
            let before = outbox.len();
            outbox.retain(|m| m.at >= cutoff);
            dropped += before - outbox.len();
        }
        while outbox.len() > OUTBOX {
            outbox.pop_front();
            dropped += 1;
        }
        stats().dropped += dropped as u64;

        if let Some(target) = &target
            && now >= next_attempt
        {
            while let Some(message) = outbox.front() {
                if client.is_none() {
                    let built = tokio::task::spawn_blocking(|| ca_client(None))
                        .await
                        .map_err(|e| format!("HTTPS client task failed: {e}"))
                        .and_then(|r| r);
                    match built {
                        Ok(built) => client = Some(built),
                        Err(e) => {
                            stats().last_error = Some(format!("no HTTPS client: {e}"));
                            next_attempt = Instant::now() + BACKOFF[BACKOFF.len() - 1];
                            break;
                        }
                    }
                }
                let Some(client) = &client else { break };
                match deliver(client, target, &host, message).await {
                    Ok(_) => {
                        outbox.pop_front();
                        failures = 0;
                        let mut stats = stats();
                        stats.sent += 1;
                        stats.last_sent = Some(SystemTime::now());
                    }
                    Err(Failure::Rejected(why)) => {
                        let key = outbox.pop_front().map(|m| m.key).unwrap_or_default();
                        caph_obs::error!(
                            "alert to {} rejected: {why}; dropped the message about {key}",
                            target.redacted()
                        );
                        let mut stats = stats();
                        stats.rejected += 1;
                        stats.last_error = Some(why);
                    }
                    Err(Failure::Retry(why)) => {
                        let wait = BACKOFF[failures.min(BACKOFF.len() - 1)];
                        failures += 1;
                        next_attempt = Instant::now() + wait;
                        caph_obs::warn!(
                            "alert to {} failed: {why}; retrying in {}s",
                            target.redacted(),
                            wait.as_secs()
                        );
                        let mut stats = stats();
                        stats.retried += 1;
                        stats.last_error = Some(why);
                        break;
                    }
                }
                beat.beat();
            }
        }
        stats().queued = outbox.len();

        // Until a notice arrives, the next retry or summary is due, or the
        // heartbeat's tick. Cancel safety: `notified` loses nothing, since
        // the queue itself holds the notices.
        let now = Instant::now();
        let sleep = if outbox.is_empty() {
            caph_proxy::supervise::TICK
        } else if now >= next_attempt {
            // `next_attempt` became due between the check above and here.
            continue;
        } else {
            next_attempt
                .saturating_duration_since(now)
                .min(caph_proxy::supervise::TICK)
        };
        let _ = race(wake.notified(), tokio::time::sleep(sleep)).await;
    }
}

/// Sends one test message now, for `caph alert-test`: the HTTP status,
/// or why it failed.
pub async fn test(shared: &Shared) -> Result<(String, u16), String> {
    let target = shared
        .current()
        .config
        .global
        .alert
        .clone()
        .ok_or("no alert target: add `alert <url>` to the Caphfile's global options")?;
    let (client, host) =
        tokio::task::spawn_blocking(|| Ok::<_, String>((ca_client(None)?, host_name())))
            .await
            .map_err(|e| format!("alert setup task failed: {e}"))??;
    let message = Message {
        severity: Severity::Info,
        key: "test alert".to_owned(),
        text: "Alerts from this server reach you (sent by `caph alert-test`).".to_owned(),
        at: SystemTime::now(),
    };
    match deliver(&client, &target, &host, &message).await {
        Ok(status) => Ok((target.redacted(), status)),
        Err(Failure::Retry(why) | Failure::Rejected(why)) => {
            Err(format!("{}: {why}", target.redacted()))
        }
    }
}

/// `status`'s view: where alerts go and how delivery went.
pub fn status(target: Option<&AlertTarget>) -> Value {
    let stats = stats();
    let time = |t: Option<SystemTime>| {
        t.map_or(Value::Null, |t| {
            Value::string(caph_codec::time::rfc3339_millis(t))
        })
    };
    Value::Object(vec![
        (
            "target".into(),
            target.map_or(Value::Null, |t| Value::string(t.redacted())),
        ),
        (
            "format".into(),
            target.map_or(Value::Null, |t| Value::string(t.format.name())),
        ),
        ("sent".into(), Value::number(stats.sent)),
        ("retried".into(), Value::number(stats.retried)),
        ("rejected".into(), Value::number(stats.rejected)),
        (
            "dropped".into(),
            Value::number(stats.dropped + caph_obs::alert::dropped()),
        ),
        ("queued".into(), Value::number(stats.queued)),
        ("last_sent".into(), time(stats.last_sent)),
        (
            "last_error".into(),
            stats
                .last_error
                .as_ref()
                .map_or(Value::Null, |e| Value::string(e.clone())),
        ),
    ])
}

const MARKER: &str = "running";

/// Records that this process serves, and describes how the previous one
/// ended if it did not stop cleanly. `upgraded`: the previous process handed
/// over to this one and is still draining, which is no failure.
pub fn mark_running(dir: &Path, upgraded: bool) -> Option<String> {
    let path = dir.join(MARKER);
    let boot = boot_id();
    let report = match std::fs::read_to_string(&path) {
        Ok(previous) if !upgraded => unclean_exit(&previous, &boot),
        _ => None,
    };
    let content = format!(
        "pid {}\nboot {boot}\nstarted {}\nversion {}\n",
        std::process::id(),
        caph_codec::time::rfc3339_millis(SystemTime::now()),
        env!("CARGO_PKG_VERSION")
    );
    let temporary = dir.join(format!("{MARKER}.{}", std::process::id()));
    let written = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .and_then(|()| std::fs::write(&temporary, content))
        .and_then(|()| std::fs::rename(&temporary, &path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temporary);
        caph_obs::debug!(
            "cannot write {}: {e}; an unclean exit will go unreported",
            path.display()
        );
    }
    report
}

/// A clean stop: the next start has nothing to report.
pub fn mark_stopped(dir: &Path) {
    let path = dir.join(MARKER);
    // Only our own marker: after a failed hand-over a replacement may have
    // written its own.
    let ours = std::fs::read_to_string(&path)
        .is_ok_and(|text| field(&text, "pid") == Some(&std::process::id().to_string()));
    if ours {
        let _ = std::fs::remove_file(path);
    }
}

fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
}

fn unclean_exit(previous: &str, boot: &str) -> Option<String> {
    let pid = field(previous, "pid").unwrap_or("?");
    // A second `caph run` next to a live one is not an unclean exit.
    let alive = pid.parse::<u32>().is_ok_and(|p| {
        p != std::process::id()
            && std::fs::read_to_string(format!("/proc/{p}/comm"))
                .is_ok_and(|comm| comm.trim() == "caph")
    });
    if alive {
        return None;
    }
    let started = field(previous, "started").unwrap_or("?");
    let version = field(previous, "version").unwrap_or("?");
    Some(if field(previous, "boot").is_some_and(|b| b != boot) {
        format!(
            "the machine restarted while caph {version} (pid {pid}, started {started}) was \
             running, without stopping it: a power cut or a kernel crash?"
        )
    } else {
        format!(
            "caph {version} (pid {pid}, started {started}) ended without shutting down: a \
             crash, an out-of-memory kill or the systemd watchdog? Its log says which."
        )
    })
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(kind: Kind, key: &str, text: &str) -> Notice {
        Notice {
            kind,
            key: key.to_owned(),
            text: text.to_owned(),
            at: SystemTime::now(),
        }
    }

    #[test]
    fn an_event_alerts_once_then_summarizes_its_repeats() {
        let mut policy = Policy::default();
        let start = Instant::now();
        let first = policy.admit(notice(Kind::Event, "task crashed: acme", "boom"), start);
        assert_eq!(
            first.map(|m| (m.severity, m.text)),
            Some((Severity::Problem, "boom".into()))
        );
        for n in 1..=3 {
            let at = start + Duration::from_secs(60 * n);
            assert!(
                policy
                    .admit(notice(Kind::Event, "task crashed: acme", "again"), at)
                    .is_none()
            );
        }
        assert!(
            policy.due(start + Duration::from_secs(3600)).is_empty(),
            "not before REPEAT"
        );
        let due = policy.due(start + REPEAT);
        assert_eq!(due.len(), 1);
        assert!(
            due[0].text.starts_with("happened 3 more times"),
            "{}",
            due[0].text
        );
        assert!(due[0].text.ends_with("latest: again"));
        assert!(
            policy.due(start + REPEAT * 2).is_empty(),
            "nothing new, nothing sent"
        );
        // After a quiet REPEAT the next one is news again.
        let later = policy.admit(
            notice(Kind::Event, "task crashed: acme", "boom"),
            start + REPEAT * 3,
        );
        assert!(later.is_some());
    }

    #[test]
    fn a_condition_alerts_once_it_held_and_its_clear_follows_once() {
        let mut policy = Policy::default();
        let start = Instant::now();
        let key = "upstream down: 10.0.0.2:80";
        let admit = |policy: &mut Policy, kind, at| policy.admit(notice(kind, key, "text"), at);
        assert!(
            admit(&mut policy, Kind::Cleared, start).is_none(),
            "never raised"
        );
        assert!(admit(&mut policy, Kind::Raised, start).is_none(), "not yet");
        assert!(policy.due(start + SETTLE / 2).is_empty());
        let raised = policy.due(start + SETTLE);
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].severity, Severity::Problem);
        assert!(policy.due(start + SETTLE * 2).is_empty(), "sent once");
        assert!(admit(&mut policy, Kind::Raised, start + SETTLE * 2).is_none());
        let cleared = admit(&mut policy, Kind::Cleared, start + SETTLE * 3);
        assert_eq!(cleared.map(|m| m.severity), Some(Severity::Resolved));
        assert!(admit(&mut policy, Kind::Cleared, start + SETTLE * 3).is_none());
    }

    #[test]
    fn a_condition_that_clears_before_it_settles_is_never_sent() {
        // An upstream still starting after a reboot: down, then up at once.
        let mut policy = Policy::default();
        let start = Instant::now();
        let key = "upstream down: 10.0.0.2:80";
        assert!(
            policy
                .admit(notice(Kind::Raised, key, "refused"), start)
                .is_none()
        );
        let at = start + SETTLE / 2;
        assert!(
            policy
                .admit(notice(Kind::Cleared, key, "passes"), at)
                .is_none()
        );
        assert!(policy.due(start + SETTLE * 10).is_empty());
    }

    #[test]
    fn keys_are_bounded() {
        let mut policy = Policy::default();
        let now = Instant::now();
        for n in 0..MAX_KEYS + 10 {
            policy.admit(notice(Kind::Event, &format!("panic at x.rs:{n}"), "p"), now);
        }
        assert_eq!(policy.keys.len(), MAX_KEYS + 1, "the rest share one key");
    }

    fn target(url: &str, format: AlertFormat) -> AlertTarget {
        AlertTarget {
            url: url.to_owned(),
            format,
        }
    }

    fn message(severity: Severity) -> Message {
        Message {
            severity,
            key: "certificate at risk: a.test".to_owned(),
            text: "expires \"soon\"".to_owned(),
            at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn each_format_gets_the_body_it_expects() {
        let ntfy = request(
            &target("https://ntfy.sh/caph-7f3k", AlertFormat::Ntfy),
            "web1",
            &message(Severity::Problem),
        );
        assert_eq!(ntfy.url, "https://ntfy.sh/", "ntfy's JSON goes to the root");
        let body = caph_codec::json::parse(&ntfy.body).unwrap();
        assert_eq!(body.get("topic").and_then(Value::as_str), Some("caph-7f3k"));
        assert_eq!(
            body.get("title").and_then(Value::as_str),
            Some("web1: certificate at risk: a.test")
        );
        assert_eq!(
            body.get("message").and_then(Value::as_str),
            Some("expires \"soon\"")
        );
        assert_eq!(body.get("priority").and_then(Value::as_u64), Some(4));

        let resolved = request(
            &target("https://ntfy.example/alerts/x", AlertFormat::Ntfy),
            "web1",
            &message(Severity::Resolved),
        );
        assert_eq!(resolved.url, "https://ntfy.example/alerts/");
        let token = request(
            &target("https://ntfy.sh/caph?auth=dG9r#x", AlertFormat::Ntfy),
            "web1",
            &message(Severity::Problem),
        );
        assert_eq!(token.url, "https://ntfy.sh/?auth=dG9r");
        let body = caph_codec::json::parse(&token.body).unwrap();
        assert_eq!(body.get("topic").and_then(Value::as_str), Some("caph"));
        let body = caph_codec::json::parse(&resolved.body).unwrap();
        assert_eq!(body.get("priority").and_then(Value::as_u64), Some(3));
        assert!(
            body.get("title")
                .and_then(Value::as_str)
                .unwrap()
                .contains("resolved")
        );

        let slack = request(
            &target("https://hooks.slack.com/services/T/B/x", AlertFormat::Slack),
            "web1",
            &message(Severity::Problem),
        );
        assert_eq!(slack.url, "https://hooks.slack.com/services/T/B/x");
        let text = caph_codec::json::parse(&slack.body).unwrap();
        assert!(
            text.get("text")
                .and_then(Value::as_str)
                .unwrap()
                .starts_with("*web1: ")
        );

        let mut long = message(Severity::Problem);
        long.text = "é".repeat(2000);
        let discord = request(
            &target("https://discord.com/api/webhooks/1/x", AlertFormat::Discord),
            "web1",
            &long,
        );
        let content = caph_codec::json::parse(&discord.body).unwrap();
        let content = content.get("content").and_then(Value::as_str).unwrap();
        assert!(content.len() <= DISCORD_MAX + '…'.len_utf8() && content.ends_with('…'));

        let json = request(
            &target("https://ops.example/hook", AlertFormat::Json),
            "web1",
            &message(Severity::Problem),
        );
        let body = caph_codec::json::parse(&json.body).unwrap();
        assert_eq!(
            body.get("severity").and_then(Value::as_str),
            Some("problem")
        );
        assert_eq!(body.get("host").and_then(Value::as_str), Some("web1"));
        assert_eq!(
            body.get("time").and_then(Value::as_str),
            Some("1970-01-01T00:00:00.000Z")
        );
    }

    #[test]
    fn an_unclean_exit_is_reported_once_and_a_clean_stop_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("caph-alerts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(mark_running(&dir, false), None, "first start");
        mark_stopped(&dir);
        assert!(!dir.join(MARKER).exists());
        assert_eq!(mark_running(&dir, false), None, "after a clean stop");

        // The process died without `mark_stopped`: pretend a dead pid.
        let marker = std::fs::read_to_string(dir.join(MARKER)).unwrap();
        let dead = marker.replace(&format!("pid {}", std::process::id()), "pid 4194305");
        std::fs::write(dir.join(MARKER), &dead).unwrap();
        let report = mark_running(&dir, false).unwrap();
        assert!(report.contains("ended without shutting down"), "{report}");
        assert!(report.contains("pid 4194305"));

        // Another boot: the machine went down under it.
        let rebooted = dead.replace(&format!("boot {}", boot_id()), "boot another-boot");
        std::fs::write(dir.join(MARKER), rebooted).unwrap();
        assert!(
            mark_running(&dir, false)
                .unwrap()
                .contains("machine restarted")
        );

        // A hand-over is no failure, and the new process owns the marker.
        std::fs::write(dir.join(MARKER), &dead).unwrap();
        assert_eq!(mark_running(&dir, true), None);
        assert!(
            std::fs::read_to_string(dir.join(MARKER))
                .unwrap()
                .contains(&format!("pid {}", std::process::id()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_marker_from_another_process_is_not_removed() {
        let dir = std::env::temp_dir().join(format!("caph-alerts-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(MARKER), "pid 4194305\n").unwrap();
        mark_stopped(&dir);
        assert!(dir.join(MARKER).exists(), "the replacement's marker stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mark_running_creates_missing_state_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir()
            .join(format!("caph-alerts-missing-{}", std::process::id()))
            .join("nested");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        assert_eq!(mark_running(&dir, false), None);
        assert!(dir.join(MARKER).exists());
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
