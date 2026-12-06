//! The watchdog: the last line of defence against failures that stay silent.
//!
//! Every few seconds it marks supervised tasks whose heartbeat stopped as
//! stuck, and pings systemd's watchdog (`WATCHDOG=1`) only while none is, so
//! a frozen runtime or a stuck task gets the whole process restarted. Every
//! hour it checks the certificates actually being served, independently of
//! the ACME manager, so an expiring certificate is reported whatever the
//! cause: a crashed or stuck renewal, a CA outage, or a `tls` file nobody
//! replaced.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use caph_obs::{
    tasks::{self, Heartbeat},
    trace::{Blame, anomaly},
};
use caph_proxy::Shared;
use caph_tls::{CertStore, x509};

use crate::notify;

/// How often the stuck check runs without a systemd watchdog.
const CHECK_EVERY: Duration = Duration::from_secs(10);
/// How often served certificates are checked and at-risk ones reported.
const CERT_CHECK_EVERY: Duration = Duration::from_secs(60 * 60);
/// A certificate is at risk with less than this fraction of its lifetime
/// left: renewal normally happens at half to two thirds.
const AT_RISK_FRACTION: f64 = 1.0 / 6.0;
/// ... or with less than this left, whatever its lifetime.
const AT_RISK_ALWAYS: Duration = Duration::from_secs(24 * 60 * 60);

pub async fn run(shared: Arc<Shared>, beat: Heartbeat) {
    let ping = notify::watchdog_interval();
    let every = ping.map_or(CHECK_EVERY, |p| p.min(CHECK_EVERY));
    let mut last_cert_check: Option<Instant> = None;
    loop {
        beat.beat();
        // Always run stuck-task detection even without a systemd watchdog, so
        // `caph status` and alerts still report stuck tasks.
        let ok = healthy();
        if ping.is_some() && ok {
            notify::notify("WATCHDOG=1");
        }
        if last_cert_check.is_none_or(|t| t.elapsed() >= CERT_CHECK_EVERY) {
            last_cert_check = Some(Instant::now());
            for risk in at_risk(&shared.certs, SystemTime::now()) {
                anomaly(
                    Blame::Ours,
                    &format!("certificate at risk: {}", risk.name),
                    &format!(
                        "expires {} and has not been renewed",
                        caph_codec::time::rfc3339_millis(risk.expires)
                    ),
                    None,
                );
            }
        }
        tokio::time::sleep(every).await;
    }
}

/// Marks stuck tasks; true when there are none, which is when systemd's
/// watchdog may be fed.
fn healthy() -> bool {
    tasks::check_stuck().is_empty()
}

/// A served certificate close to expiry.
pub struct AtRisk {
    pub name: String,
    pub expires: SystemTime,
}

/// Served certificates with less than a sixth of their lifetime (or a day)
/// left, sorted by name.
pub fn at_risk(certs: &CertStore, now: SystemTime) -> Vec<AtRisk> {
    let served = certs.served();
    let mut risks: Vec<AtRisk> = served
        .entries()
        .filter_map(|(name, key)| {
            let info = x509::parse(key.cert.first()?).ok()?;
            let lifetime = info.not_after.duration_since(info.not_before).ok()?;
            let left = info.not_after.duration_since(now).unwrap_or_default();
            (left < lifetime.mul_f64(AT_RISK_FRACTION) || left < AT_RISK_ALWAYS).then_some(AtRisk {
                name,
                expires: info.not_after,
            })
        })
        .collect();
    risks.sort_by(|a, b| a.name.cmp(&b.name));
    risks
}

#[cfg(test)]
mod tests {
    use caph_tls::{Certs, selfsigned, store::certified_key};
    use rustls::pki_types::PrivateKeyDer;

    use super::*;

    fn certificate(name: &str, valid: Duration) -> Arc<rustls::sign::CertifiedKey> {
        let issued = selfsigned::generate(&[name], valid, &[]).unwrap();
        certified_key(
            vec![issued.cert_der.into()],
            PrivateKeyDer::Pkcs8(issued.key_pkcs8.into()),
        )
        .unwrap()
    }

    #[test]
    fn expiring_certificates_are_at_risk_whatever_their_source() {
        let store = CertStore::new();
        let mut files = Certs::default();
        files.insert(
            "old.test",
            certificate("old.test", Duration::from_secs(3600)),
        );
        files.insert(
            "*.fresh.test",
            certificate("*.fresh.test", Duration::from_secs(90 * 86_400)),
        );
        store.replace_files(files);
        let mut managed = Certs::default();
        // Six days, checked on day five: less than a sixth left.
        managed.insert(
            "short.test",
            certificate("short.test", Duration::from_secs(6 * 86_400)),
        );
        store.replace_managed(managed);

        let now = SystemTime::now();
        let names =
            |at| -> Vec<String> { at_risk(&store, at).into_iter().map(|r| r.name).collect() };
        assert_eq!(names(now), ["old.test"], "an hour left is always at risk");
        assert_eq!(
            names(now + Duration::from_secs(5 * 86_400)),
            ["old.test", "short.test"]
        );
        assert!(
            !names(now + Duration::from_secs(60 * 86_400)).contains(&"*.fresh.test".to_owned())
        );
    }

    fn global_registry_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn a_stuck_task_stops_the_systemd_watchdog() {
        let _guard = global_registry_lock();
        let task = tasks::register("test watchdog", Duration::from_millis(10));
        let beat = task.heartbeat();
        assert!(healthy());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!healthy(), "no WATCHDOG=1 while a task is stuck");
        beat.beat();
        assert!(healthy(), "feeding resumes once it makes progress");
    }

    #[test]
    fn run_marks_stuck_tasks_even_without_systemd_watchdog() {
        let _guard = global_registry_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let config = caph_config::load_str("G", "", &|_| None).unwrap();
            let shared = Shared::new(config).unwrap();
            let task = tasks::register("test watchdog no systemd", Duration::from_millis(10));
            tokio::time::sleep(Duration::from_millis(30)).await;
            let handle = tokio::spawn(run(shared, Heartbeat::detached()));
            for _ in 0..50 {
                if task.state() == tasks::State::Stuck {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            handle.abort();
            assert_eq!(
                task.state(),
                tasks::State::Stuck,
                "stuck detection must run even when WATCHDOG_USEC is unset"
            );
        });
    }
}
