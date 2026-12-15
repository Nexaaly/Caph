//! The real executable installs completion, loads it in a fresh Bash, and
//! limits automatic setup to the documented terminal invocation.

mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const BINARY: &str = env!("CARGO_BIN_EXE_caph");
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "caph-completion-cli-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn cli(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .env("HOME", &self.0)
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("SHELL", "/bin/bash")
            .env_remove("CAPH_COMPLETION");
        command
    }
}

#[test]
fn setup_creates_private_completion_directories_with_a_group_writable_umask() {
    if Command::new("bash").arg("--version").output().is_err() {
        common::skip("Bash is needed for the completion umask test");
        return;
    }
    let home = Home::new();
    let output = Command::new("bash")
        .args([
            "--noprofile",
            "--norc",
            "-c",
            "umask 002; exec \"$1\" completion install",
            "bash",
            BINARY,
        ])
        .env("HOME", &home.0)
        .env("XDG_DATA_HOME", home.0.join("data"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let directory = home.0.join("data/bash-completion/completions");
    assert_eq!(
        fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn explicit_setup_loads_in_a_fresh_shell_and_machine_commands_stay_clean() {
    if Command::new("bash").arg("--version").output().is_err() {
        common::skip("Bash is needed for completion startup");
        return;
    }
    let home = Home::new();
    let printed = home.cli().args(["completion", "bash"]).output().unwrap();
    assert!(printed.status.success());
    assert!(printed.stdout.starts_with(b"# Caph Bash completion."));
    assert!(!home.0.join(".bashrc").exists());
    let version = home.cli().arg("version").output().unwrap();
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        format!("caph {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(!home.0.join(".bashrc").exists());
    let setup = home.cli().args(["completion", "install"]).output().unwrap();
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let before = fs::read(home.0.join(".bashrc")).unwrap();
    assert!(
        home.cli()
            .args(["completion", "install"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(home.0.join(".bashrc")).unwrap(), before);
    for name in [".bashrc", ".bash_profile"] {
        let output = Command::new("bash")
            .args(["--noprofile", "--rcfile"])
            .arg(home.0.join(name))
            .args(["-i", "-c", "complete -p caph"])
            .env("HOME", &home.0)
            .env("XDG_DATA_HOME", home.0.join("data"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("_caph_complete caph"));
    }
}

#[test]
fn terminal_check_installs_automatically_and_the_opt_out_is_respected() {
    if Command::new("python3").arg("--version").output().is_err() {
        common::skip("Python 3 is needed for the terminal completion test");
        return;
    }
    let runner = r#"
import os,pty,subprocess,sys,time,select
master,slave=pty.openpty()
proc=subprocess.Popen(sys.argv[1:],stdin=slave,stdout=slave,stderr=slave)
os.close(slave); output=bytearray(); deadline=time.monotonic()+10
while time.monotonic()<deadline:
    ready,_,_=select.select([master],[],[],.1)
    if ready:
        try: chunk=os.read(master,65536)
        except OSError: break
        if not chunk: break
        output.extend(chunk)
    if proc.poll() is not None and not ready: break
else:
    proc.kill()
code=proc.wait(timeout=5); os.close(master)
sys.stdout.buffer.write(output); sys.exit(code)
"#;
    for disabled in [false, true] {
        let home = Home::new();
        let config = home.0.join("Caphfile");
        fs::write(&config, ":8080 {\n    reply hello\n}\n").unwrap();
        let mut command = Command::new("python3");
        command
            .args(["-c", runner, BINARY, "check", "--offline", "--config"])
            .arg(config)
            .env("HOME", &home.0)
            .env("XDG_DATA_HOME", home.0.join("data"))
            .env("SHELL", "/bin/bash")
            .env_remove("CAPH_COMPLETION");
        if disabled {
            command.env("CAPH_COMPLETION", "off");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            home.0.join(".bashrc").exists(),
            !disabled && caph_sys::effective_user_id() != 0
        );
    }
    let home = Home::new();
    let config = home.0.join("Caphfile");
    fs::write(&config, ":8080 {\n    reply hello\n}\n").unwrap();
    assert!(
        home.cli()
            .args(["check", "--offline", "--config"])
            .arg(config)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!home.0.join(".bashrc").exists());
}
