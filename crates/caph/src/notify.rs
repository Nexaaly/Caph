//! systemd's service notification protocol (sd_notify(3)) on std only: one
//! datagram to `$NOTIFY_SOCKET`, a filesystem path or an abstract `@name`.
//! Outside systemd (or with `Type=exec`) the variable is unset and every call
//! does nothing.

use std::{os::unix::net::UnixDatagram, time::Duration};

/// Sends `state` (for example `READY=1`). Returns whether it was delivered.
pub fn notify(state: &str) -> bool {
    let Ok(target) = std::env::var("NOTIFY_SOCKET") else {
        return false;
    };
    let Ok(socket) = UnixDatagram::unbound() else {
        return false;
    };
    // Never block the watchdog or control loop if systemd's notify socket
    // buffer is congested.
    if socket.set_nonblocking(true).is_err() {
        return false;
    }
    match target.strip_prefix('@') {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .and_then(|addr| socket.send_to_addr(state.as_bytes(), &addr))
                .is_ok()
        }
        None => socket.send_to(state.as_bytes(), &target).is_ok(),
    }
}

/// How often to send `WATCHDOG=1`, when systemd asked for it
/// (`WatchdogSec=`): half the timeout, as sd_watchdog_enabled(3) advises.
pub fn watchdog_interval() -> Option<Duration> {
    // The request applies to one process only: ignore it if it names another.
    if let Ok(pid) = std::env::var("WATCHDOG_PID")
        && pid.parse::<u32>().ok() != Some(std::process::id())
    {
        return None;
    }
    parse_watchdog_usec(&std::env::var("WATCHDOG_USEC").ok()?)
}

fn parse_watchdog_usec(raw: &str) -> Option<Duration> {
    let usec: u64 = raw.parse().ok()?;
    (usec > 0).then(|| Duration::from_micros((usec / 2).max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_to_a_path_socket() {
        let dir = std::env::temp_dir().join(format!("caph-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        // SAFETY: no other test in this binary reads or writes the
        // environment (the CLI tests only parse arguments), so nothing races
        // this write.
        unsafe { std::env::set_var("NOTIFY_SOCKET", &path) };
        assert!(notify("READY=1"));
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        // SAFETY: as above.
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
        assert!(!notify("READY=1"), "outside systemd nothing is sent");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watchdog_interval_never_rounds_down_to_zero() {
        assert_eq!(parse_watchdog_usec("0"), None);
        assert_eq!(parse_watchdog_usec("1"), Some(Duration::from_micros(1)));
        assert_eq!(
            parse_watchdog_usec("60000000"),
            Some(Duration::from_secs(30))
        );
    }
}
