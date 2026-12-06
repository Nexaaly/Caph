//! Completion installation boundaries and actual Bash suggestion behavior.

use super::install::{Error, Installed};
#[path = "../../tests/common/mod.rs"]
mod common;
use super::*;
use std::{fs, os::unix::fs::symlink, path::PathBuf, process::Command as Process};

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "caph-completion-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn install(&self) -> Result<Installed, Error> {
        install::install_at(&self.0, &self.0.join(".local/share"))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn setup_preserves_existing_rc_and_is_idempotent() {
    let home = Home::new();
    fs::write(home.0.join(".bashrc"), b"export MY_SETTING='keep me'").unwrap();
    let first = home.install().unwrap();
    assert!(first.changed);
    let rc = fs::read_to_string(home.0.join(".bashrc")).unwrap();
    assert!(rc.starts_with("export MY_SETTING='keep me'\n"));
    assert_eq!(rc.matches("# >>> Caph Bash completion >>>").count(), 1);
    assert_eq!(fs::read_to_string(&first.script).unwrap(), SCRIPT);
    assert!(home.0.join(".bash_profile").is_file());
    assert!(!home.install().unwrap().changed);
    assert_eq!(fs::read_to_string(home.0.join(".bashrc")).unwrap(), rc);
}

#[test]
fn login_setup_uses_the_existing_profile_without_hiding_it() {
    let home = Home::new();
    fs::write(home.0.join(".profile"), "export KEEP_LOGIN_SETTING=yes\n").unwrap();
    home.install().unwrap();
    assert!(!home.0.join(".bash_profile").exists());
    let profile = fs::read_to_string(home.0.join(".profile")).unwrap();
    assert!(profile.starts_with("export KEEP_LOGIN_SETTING=yes\n"));
    assert_eq!(profile.matches("# >>> Caph Bash completion >>>").count(), 1);
    assert!(!home.install().unwrap().changed);
    assert_eq!(
        fs::read_to_string(home.0.join(".profile")).unwrap(),
        profile
    );
}

#[test]
fn stale_managed_script_is_refreshed_without_duplicating_startup() {
    let home = Home::new();
    let first = home.install().unwrap();
    let rc = fs::read(home.0.join(".bashrc")).unwrap();
    fs::write(
        &first.script,
        "# Caph Bash completion. Old managed version\n",
    )
    .unwrap();
    assert!(home.install().unwrap().changed);
    assert_eq!(fs::read(first.script).unwrap(), SCRIPT.as_bytes());
    assert_eq!(fs::read(home.0.join(".bashrc")).unwrap(), rc);
}

#[test]
fn custom_completion_and_malformed_blocks_are_preserved() {
    let home = Home::new();
    let script = home.0.join(".local/share/bash-completion/completions/caph");
    fs::create_dir_all(script.parent().unwrap()).unwrap();
    fs::write(&script, "# my own completion\n").unwrap();
    assert!(home.install().is_err());
    assert_eq!(
        fs::read_to_string(&script).unwrap(),
        "# my own completion\n"
    );
    assert!(!home.0.join(".bashrc").exists());
    fs::remove_file(script).unwrap();
    fs::write(home.0.join(".bashrc"), "# >>> Caph Bash completion >>>\n").unwrap();
    assert!(home.install().is_err());
    assert_eq!(
        fs::read_to_string(home.0.join(".bashrc")).unwrap(),
        "# >>> Caph Bash completion >>>\n"
    );
}

#[test]
fn rc_symlink_stays_a_symlink_and_an_outside_target_is_refused() {
    let home = Home::new();
    fs::write(home.0.join("startup"), "# existing rc\n").unwrap();
    symlink("startup", home.0.join(".bashrc")).unwrap();
    home.install().unwrap();
    assert!(
        fs::symlink_metadata(home.0.join(".bashrc"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::read_to_string(home.0.join("startup"))
            .unwrap()
            .starts_with("# existing rc\n")
    );
    let outside = Home::new();
    fs::write(outside.0.join("rc"), "# leave this alone\n").unwrap();
    fs::remove_file(home.0.join(".bashrc")).unwrap();
    symlink(outside.0.join("rc"), home.0.join(".bashrc")).unwrap();
    assert!(home.install().is_err());
    assert_eq!(
        fs::read_to_string(outside.0.join("rc")).unwrap(),
        "# leave this alone\n"
    );
}

#[test]
fn automatic_setup_requires_an_ordinary_terminal_bash_command() {
    let check = Command::Check {
        config: None,
        offline: true,
    };
    assert!(eligible(
        &check,
        Some(Path::new("/bin/bash")),
        true,
        1000,
        false
    ));
    assert!(!eligible(
        &check,
        Some(Path::new("/bin/bash")),
        false,
        1000,
        false
    ));
    assert!(!eligible(
        &check,
        Some(Path::new("/bin/bash")),
        true,
        0,
        false
    ));
    assert!(!eligible(
        &check,
        Some(Path::new("/bin/bash")),
        true,
        1000,
        true
    ));
    assert!(!eligible(
        &check,
        Some(Path::new("/bin/zsh")),
        true,
        1000,
        false
    ));
    for command in [
        Command::Help,
        Command::Version,
        Command::Run { config: None },
        Command::Proxy {
            from: ":8080".into(),
            to: vec!["localhost:9000".into()],
        },
        Command::ImportCaddy {
            caddyfile: "Caddyfile".into(),
        },
        Command::Completion(crate::cli::Completion::Bash),
    ] {
        assert!(!eligible(
            &command,
            Some(Path::new("/bin/bash")),
            true,
            1000,
            false
        ));
    }
}

#[test]
fn bash_script_suggests_valid_flags_values_and_paths_with_spaces() {
    if Process::new("bash").arg("--version").output().is_err() {
        common::skip("Bash is needed for completion behavior");
        return;
    }
    let home = Home::new();
    let installed = home.install().unwrap();
    fs::write(home.0.join("Caph file"), ":8080 {\n reply hello\n}\n").unwrap();
    let test = r#"
source "$1"
COMP_WORDS=(caph check --of); COMP_CWORD=2; _caph_complete
[[ ${COMPREPLY[*]} == --offline ]] || exit 11
COMP_WORDS=(caph log-level de); COMP_CWORD=2; _caph_complete
[[ ${COMPREPLY[*]} == debug ]] || exit 12
COMP_WORDS=(caph completion in); COMP_CWORD=2; _caph_complete
[[ ${COMPREPLY[*]} == install ]] || exit 13
COMP_WORDS=(caph check --config 'Caph f'); COMP_CWORD=3; _caph_complete
[[ ${#COMPREPLY[@]} == 1 && ${COMPREPLY[0]} == 'Caph file' ]] || exit 14
COMP_WORDS=(caph upgrade --b); COMP_CWORD=2; _caph_complete
[[ ${COMPREPLY[*]} == --binary ]] || exit 15
complete -p caph
"#;
    let output = Process::new("bash")
        .args(["--noprofile", "--norc", "-c", test, "bash"])
        .arg(installed.script)
        .current_dir(&home.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_short_lived_startup_lock_does_not_break_setup() {
    let home = Home::new();
    let path = home.0.join(".bashrc");
    fs::write(&path, "# existing startup\n").unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.try_lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        file.unlock().unwrap();
    });
    home.install().unwrap();
    release.join().unwrap();
    assert!(
        fs::read_to_string(path)
            .unwrap()
            .starts_with("# existing startup\n")
    );
}
