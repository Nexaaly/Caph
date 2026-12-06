//! Installs the embedded completion atomically and appends one Bash startup block.
//! Existing startup text and symlinks within the user's home are preserved.
//! Foreign completions, unsafe paths and incomplete managed blocks are refused.

use super::SCRIPT;
use std::{
    fmt, fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const START: &[u8] = b"# >>> Caph Bash completion >>>";
const END: &[u8] = b"# <<< Caph Bash completion <<<";
const MAX_RC: u64 = 1024 * 1024;
const MAX_SCRIPT: u64 = 128 * 1024;
const BLOCK: &str = r#"
# >>> Caph Bash completion >>>
if [ -n "${BASH_VERSION-}" ]; then
    case $- in
        *i*)
            case "${XDG_DATA_HOME-}" in
                /*) _caph_completion_path="$XDG_DATA_HOME/bash-completion/completions/caph" ;;
                *) _caph_completion_path="$HOME/.local/share/bash-completion/completions/caph" ;;
            esac
            if [ -r "$_caph_completion_path" ]; then
                . "$_caph_completion_path"
            fi
            unset _caph_completion_path
            ;;
    esac
fi
# <<< Caph Bash completion <<<
"#;
static NEXT: AtomicU64 = AtomicU64::new(0);

struct StartupLock(fs::File);

impl Drop for StartupLock {
    fn drop(&mut self) {
        // A concurrent subprocess can briefly inherit the open descriptor
        // before exec closes CLOEXEC files. Release explicitly, rather than
        // waiting for every inherited reference to close.
        let _ = self.0.unlock();
    }
}

fn startup_lock(file: fs::File) -> Result<StartupLock, Error> {
    let deadline = Instant::now() + Duration::from_millis(200);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StartupLock(file)),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(Error::Io(
                    "lock Bash startup file",
                    io::ErrorKind::WouldBlock.into(),
                ));
            }
            Err(fs::TryLockError::Error(e)) => return Err(Error::Io("lock Bash startup file", e)),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Io(&'static str, io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => f.write_str(why),
            Self::Io(action, error) => write!(f, "{action}: {error}"),
        }
    }
}

pub struct Installed {
    pub script: PathBuf,
    pub changed: bool,
}

pub fn install() -> Result<Installed, Error> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(Error::Invalid("HOME must name your home directory"))?;
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    install_at(&home, &data)
}

fn owned(meta: &fs::Metadata) -> bool {
    meta.uid() == caph_sys::effective_user_id() && meta.permissions().mode() & 0o022 == 0
}

fn directory(path: &Path) -> Result<(), Error> {
    let existing = path.ancestors().find(|p| p.exists()).ok_or(Error::Invalid(
        "completion directory has no existing parent",
    ))?;
    let meta = fs::metadata(existing).map_err(|e| Error::Io("read completion directory", e))?;
    if !meta.is_dir() || !owned(&meta) {
        return Err(Error::Invalid(
            "completion directory must belong to you and not be writable by other users",
        ));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| Error::Io("create completion directory", e))?;
    let meta = fs::metadata(path).map_err(|e| Error::Io("read completion directory", e))?;
    if !owned(&meta) {
        return Err(Error::Invalid(
            "completion directory must not be writable by other users",
        ));
    }
    Ok(())
}

fn read_owned(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(Error::Invalid(
                "completion file must be a regular file, not a symlink or device",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io("read completion metadata", e)),
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io("read installed completion", e)),
    };
    let meta = file
        .metadata()
        .map_err(|e| Error::Io("read completion metadata", e))?;
    if !meta.is_file() || !owned(&meta) || meta.len() > limit {
        return Err(Error::Invalid(
            "installed completion must be a small file owned by you",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Io("read installed completion", e))?;
    if bytes.len() as u64 > limit {
        return Err(Error::Invalid("installed completion is too large"));
    }
    Ok(Some(bytes))
}

fn write_script(path: &Path) -> Result<(), Error> {
    let temp = path.with_file_name(format!(
        ".caph-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|e| Error::Io("create completion file", e))?;
        file.write_all(SCRIPT.as_bytes())
            .map_err(|e| Error::Io("write completion file", e))?;
        file.sync_all()
            .map_err(|e| Error::Io("sync completion file", e))?;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o644))
            .map_err(|e| Error::Io("set completion permissions", e))?;
        fs::rename(&temp, path).map_err(|e| Error::Io("install completion file", e))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub(super) fn install_at(home: &Path, data: &Path) -> Result<Installed, Error> {
    let home = fs::canonicalize(home).map_err(|e| Error::Io("read home directory", e))?;
    let meta = fs::metadata(&home).map_err(|e| Error::Io("read home directory", e))?;
    if !meta.is_dir() || meta.uid() != caph_sys::effective_user_id() {
        return Err(Error::Invalid(
            "run completion install as your own user, without sudo",
        ));
    }
    if !owned(&meta) {
        return Err(Error::Invalid(
            "your home directory must not be writable by other users",
        ));
    }
    let script = data.join("bash-completion/completions/caph");
    let script_dir = script.parent().expect("completion parent");
    let previous = read_owned(&script, MAX_SCRIPT)?;
    if previous
        .as_ref()
        .is_some_and(|bytes| !bytes.starts_with(b"# Caph Bash completion."))
    {
        return Err(Error::Invalid(
            "an existing custom Caph completion was preserved; print ours with caph completion bash",
        ));
    }
    let profile = [".bash_profile", ".bash_login", ".profile"]
        .into_iter()
        .find(|name| fs::symlink_metadata(home.join(name)).is_ok())
        .unwrap_or(".bash_profile");
    // Validate both startup files and directory ownership before creating
    // anything, so a refusal never leaves partial changes behind.
    validate_startup_path(&home, ".bashrc")?;
    validate_startup_path(&home, profile)?;
    directory(script_dir)?;
    let script_changed = previous.as_deref() != Some(SCRIPT.as_bytes());
    if script_changed {
        write_script(&script)?;
    }
    let rc_changed = enable_startup(&home, ".bashrc")?;
    let profile_changed = enable_startup(&home, profile)?;
    Ok(Installed {
        script,
        changed: script_changed || rc_changed || profile_changed,
    })
}

fn validate_startup_path(home: &Path, name: &str) -> Result<PathBuf, Error> {
    let rc = home.join(name);
    match fs::symlink_metadata(&rc) {
        Ok(meta) => {
            if !meta.file_type().is_file() && !meta.file_type().is_symlink() {
                return Err(Error::Invalid("Bash startup file must be a regular file"));
            }
            let resolved =
                fs::canonicalize(&rc).map_err(|e| Error::Io("resolve Bash startup file", e))?;
            if !resolved.starts_with(home) {
                return Err(Error::Invalid(
                    "Bash startup file points outside your home; install its source line yourself",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::Io("read Bash startup file", e)),
    }
    Ok(rc)
}

fn enable_startup(home: &Path, name: &str) -> Result<bool, Error> {
    let rc = validate_startup_path(home, name)?;
    let rc_file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&rc)
        .map_err(|e| Error::Io("open Bash startup file", e))?;
    let meta = rc_file
        .metadata()
        .map_err(|e| Error::Io("read Bash startup file metadata", e))?;
    if !meta.is_file() || !owned(&meta) || meta.len() > MAX_RC {
        return Err(Error::Invalid(
            "Bash startup file must be a small file owned by you and not writable by others",
        ));
    }
    let mut locked = startup_lock(rc_file)?;
    let rc_file = &mut locked.0;
    let mut existing = Vec::new();
    (&mut *rc_file)
        .take(MAX_RC + 1)
        .read_to_end(&mut existing)
        .map_err(|e| Error::Io("read Bash startup file", e))?;
    if existing.len() as u64 > MAX_RC {
        return Err(Error::Invalid("Bash startup file is too large"));
    }
    let starts = existing
        .windows(START.len())
        .filter(|w| *w == START)
        .count();
    let ends = existing.windows(END.len()).filter(|w| *w == END).count();
    if starts != ends || starts > 1 {
        return Err(Error::Invalid(
            "the Caph block in Bash startup file is incomplete or duplicated",
        ));
    }
    if starts == 1 {
        let start = existing
            .windows(START.len())
            .position(|w| w == START)
            .expect("start marker");
        let end = existing
            .windows(END.len())
            .position(|w| w == END)
            .expect("end marker");
        if start >= end {
            return Err(Error::Invalid(
                "the Caph markers in Bash startup file are out of order",
            ));
        }
    }
    if starts == 0 {
        rc_file
            .write_all(BLOCK.as_bytes())
            .map_err(|e| Error::Io("enable Bash completion in Bash startup file", e))?;
        rc_file
            .sync_all()
            .map_err(|e| Error::Io("sync Bash startup file", e))?;
    }
    Ok(starts == 0)
}
