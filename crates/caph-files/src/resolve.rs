//! Request path to an open file under a site root, Caddy-compatible:
//! `try` candidates first (`try_files`), then index files for directories, and
//! the canonical-URI redirects Caddy's `file_server` makes.
//!
//! Containment is checked on the file actually opened, not on a path string:
//! after `open`, `/proc/self/fd/N` names the real file, and it must sit under
//! the canonical root. A symlink swapped in between a check and the open (the
//! classic TOCTOU escape) is caught this way. The request path reaching here
//! is already canonical (`caph-http/src/uri.rs`: no `..`, no NUL, no encoded
//! separators), so this is defense in depth, not the first line.
//!
//! All I/O here is blocking; callers run it on a blocking thread.

use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata, OpenOptions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Linux `O_NONBLOCK` so opening a FIFO or blocking device node under the site
/// root never stalls a Tokio blocking thread before `meta.is_file()` rejects it.
const O_NONBLOCK: i32 = 0o4000;
/// Linux `ENXIO` (e.g. opening a Unix domain socket or detached device node).
const ENXIO: i32 = 6;
/// Linux `ENAMETOOLONG`.
const ENAMETOOLONG: i32 = 36;
/// Linux `ELOOP` (symbolic link loop).
const ELOOP: i32 = 40;

pub struct Options<'a> {
    pub root: &'a Path,
    /// Candidates with `{path}` standing for the request path, tried in order;
    /// one ending in `/` matches a directory, any other a regular file.
    pub try_files: &'a [String],
    /// File names served for a directory, in order.
    pub index: &'a [String],
}

#[derive(Debug)]
pub enum Resolution {
    File(OpenFile),
    /// Directory requested without its trailing slash: redirect to add it.
    AddSlash,
    /// File requested with a trailing slash: redirect to remove it.
    RemoveSlash,
    NotFound,
}

/// Filesystem identity of an opened regular file, for cache revalidation.
/// Comparing `(dev, ino, len, modified, ctime_sec, ctime_nsec)` detects
/// in-place edits, same-length atomic replacements (`rename(2)`), and
/// backdated writes whose `mtime` alone did not move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub modified: SystemTime,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl FileIdentity {
    /// Captures device, inode, length, nanosecond `mtime`, and nanosecond Unix
    /// `ctime` from file metadata.
    pub fn from_metadata(meta: &Metadata) -> io::Result<FileIdentity> {
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            modified: meta.modified()?,
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
}

#[derive(Debug)]
pub struct OpenFile {
    pub file: File,
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub modified: SystemTime,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    /// The file actually served, for the content type.
    pub path: PathBuf,
}

impl OpenFile {
    pub fn identity(&self) -> FileIdentity {
        FileIdentity {
            dev: self.dev,
            ino: self.ino,
            len: self.len,
            modified: self.modified,
            ctime_sec: self.ctime_sec,
            ctime_nsec: self.ctime_nsec,
        }
    }
}

/// Resolution result when precompressed sidecars were also probed.
#[derive(Debug)]
pub enum ResolvedWithSidecar {
    File {
        base: OpenFile,
        /// Index into the requested `sidecar_exts` slice of the first existing
        /// fresh, contained sidecar, along with its open handle.
        sidecar: Option<(usize, OpenFile)>,
        /// `true` when `try_files` rewrote the request path to a different
        /// target (for example SPA fallback `/random -> /index.html` or
        /// `/about -> /about.html`), and `false` for direct file or directory
        /// index matches.
        rewritten: bool,
    },
    AddSlash,
    RemoveSlash,
    NotFound,
}

/// Returns `true` when `path` already has a precompressed sidecar extension
/// (`.zst`, `.br`, `.gz`), so serving an archive never stacks a second
/// `Content-Encoding` from an accidental `.gz.br` or `.gz.gz` neighbor.
pub fn is_precompressed_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        e.eq_ignore_ascii_case("zst")
            || e.eq_ignore_ascii_case("br")
            || e.eq_ignore_ascii_case("gz")
    })
}

/// Maps a canonical, decoded request path (`/docs/a b.html`) to a file.
pub fn resolve(options: &Options<'_>, request_path: &[u8]) -> io::Result<Resolution> {
    match resolve_with_sidecar(options, request_path, &[])? {
        ResolvedWithSidecar::File { base, .. } => Ok(Resolution::File(base)),
        ResolvedWithSidecar::AddSlash => Ok(Resolution::AddSlash),
        ResolvedWithSidecar::RemoveSlash => Ok(Resolution::RemoveSlash),
        ResolvedWithSidecar::NotFound => Ok(Resolution::NotFound),
    }
}

/// Like [`resolve`], also probing `sidecar_exts` (e.g. `&["br", "gz"]`) in
/// order under the same canonical root and containment rules without
/// canonicalizing `options.root` twice.
pub fn resolve_with_sidecar(
    options: &Options<'_>,
    request_path: &[u8],
    sidecar_exts: &[&str],
) -> io::Result<ResolvedWithSidecar> {
    // Reject dotfiles and dot-directories by default (`.git`, `.env`,
    // `.htpasswd`), allowing only top-level `/.well-known/...` (RFC 8615).
    if has_hidden_segment(request_path) {
        return Ok(ResolvedWithSidecar::NotFound);
    }
    let root = options.root.canonicalize()?;
    let mut effective = request_path.to_vec();
    for candidate in options.try_files {
        let candidate = expand(candidate, request_path);
        if has_hidden_segment(&candidate) {
            continue;
        }
        let wants_dir = candidate.ends_with(b"/");
        let candidate_path = join(&root, &candidate);
        match std::fs::metadata(&candidate_path) {
            Ok(meta)
                if meta.is_dir() == wants_dir
                    && (wants_dir || meta.is_file())
                    && is_contained_path(&root, options.root, &candidate_path) =>
            {
                effective = candidate;
                break;
            }
            _ => {}
        }
    }
    // Caddy only redirects when the last path element was not rewritten, so
    // a `try` rewrite never turns into a redirect loop (caddy#4205).
    let base_rewritten = base_name(&effective) != base_name(request_path);
    // True whenever `try_files` selected a target path different from the
    // request path (including SPA fallbacks that share a basename).
    let try_rewritten = effective != request_path;
    let slash = request_path.ends_with(b"/");

    // `about.html/` must stat as `about.html` (ENOTDIR otherwise) so that
    // the redirect below can remove the slash. Treat PermissionDenied like
    // NotFound (matching `open_contained`) so unreadable subdirectories do not
    // become a 500 vs 404 existence oracle.
    let path = join(&root, effective.strip_suffix(b"/").unwrap_or(&effective));
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        Err(e) if is_missing(&e) || e.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(ResolvedWithSidecar::NotFound);
        }
        Err(e) => return Err(e),
    };
    let base = if meta.is_dir() {
        let mut found = None;
        for name in options.index {
            let index = path.join(name);
            if let Some(file) = open_contained(&root, options.root, &index)? {
                if !base_rewritten && !slash {
                    return Ok(ResolvedWithSidecar::AddSlash);
                }
                found = Some(file);
                break;
            }
        }
        match found {
            Some(file) => file,
            None => return Ok(ResolvedWithSidecar::NotFound), // no directory listings
        }
    } else {
        if !meta.is_file() {
            return Ok(ResolvedWithSidecar::NotFound);
        }
        let Some(file) = open_contained(&root, options.root, &path)? else {
            return Ok(ResolvedWithSidecar::NotFound);
        };
        if !base_rewritten && slash {
            return Ok(ResolvedWithSidecar::RemoveSlash);
        }
        file
    };

    let mut sidecar = None;
    if base.len > 0 && !sidecar_exts.is_empty() && !is_precompressed_extension(&base.path) {
        for (idx, ext) in sidecar_exts.iter().enumerate() {
            if let Some(open) = open_sidecar_under(&root, options.root, &base.path, ext)? {
                // Skip empty or stale sidecars: a 0 byte compressed stream is
                // never valid for a nonempty base file, and a sidecar strictly
                // older than base may hold outdated content.
                if open.len == 0 || open.modified < base.modified {
                    continue;
                }
                sidecar = Some((idx, open));
                break;
            }
        }
    }
    Ok(ResolvedWithSidecar::File {
        base,
        sidecar,
        rewritten: try_rewritten,
    })
}

/// Opens a precompressed sidecar `<file_path>.<extension>` under `root`,
/// enforcing the same symlink containment, regular file, and dotfile checks
/// as [`resolve`].
///
/// Unusable sidecars (missing files, symlink loops, sockets/devices,
/// directories/FIFOs, permission denied, or 0 byte files) return `Ok(None)`
/// so a bad sidecar never breaks serving a valid base file.
pub fn open_sidecar(
    root: &Path,
    file_path: &Path,
    extension: &str,
) -> io::Result<Option<OpenFile>> {
    let canonical_root = root.canonicalize()?;
    open_sidecar_under(&canonical_root, root, file_path, extension)
}

fn open_sidecar_under(
    canonical_root: &Path,
    root: &Path,
    file_path: &Path,
    extension: &str,
) -> io::Result<Option<OpenFile>> {
    if extension.is_empty()
        || extension.contains(['/', '\0'])
        || is_precompressed_extension(file_path)
    {
        return Ok(None);
    }
    let mut candidate = OsString::with_capacity(file_path.as_os_str().len() + 1 + extension.len());
    candidate.push(file_path.as_os_str());
    candidate.push(".");
    candidate.push(extension);
    match open_contained(canonical_root, root, Path::new(&candidate)) {
        Ok(Some(open)) if open.len > 0 => Ok(Some(open)),
        Ok(_) => Ok(None),
        Err(e) if is_unusable_sidecar_error(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Opens `path` if it is a regular file whose real location is under the root.
fn open_contained(canonical_root: &Path, root: &Path, path: &Path) -> io::Result<Option<OpenFile>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if is_missing(&e) || e.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let meta: Metadata = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let real = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let real = strip_deleted(&file, real);
    if !is_allowed_under(&real, canonical_root, root) {
        return Ok(None);
    }
    let id = FileIdentity::from_metadata(&meta)?;
    Ok(Some(OpenFile {
        dev: id.dev,
        ino: id.ino,
        len: id.len,
        modified: id.modified,
        ctime_sec: id.ctime_sec,
        ctime_nsec: id.ctime_nsec,
        path: real,
        file,
    }))
}

/// Returns `true` when any path segment begins with `.`, except a top-level
/// `.well-known` directory (RFC 8615, needed for ACME, `security.txt`, and
/// OpenID discovery). Dotfiles *inside* `/.well-known/` or nested `.well-known`
/// directories remain hidden.
fn has_hidden_segment(path: &[u8]) -> bool {
    for (index, segment) in path
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if segment.starts_with(b".") && !(index == 0 && segment == b".well-known") {
            return true;
        }
    }
    false
}

/// Returns `true` if `real` stays within `canonical_root` (re-resolving `root`
/// once for atomic deploy symlink flips) AND its relative segments under the
/// root contain no hidden dotfiles outside top-level `.well-known`.
fn is_allowed_under(real: &Path, canonical_root: &Path, root: &Path) -> bool {
    if let Ok(rel) = real.strip_prefix(canonical_root) {
        return !has_hidden_segment(rel.as_os_str().as_bytes());
    }
    // A deploy may flip a `current` symlink between our two resolutions of
    // the root; re-resolve once before refusing.
    root.canonicalize().is_ok_and(|fresh| {
        real.strip_prefix(&fresh)
            .is_ok_and(|rel| !has_hidden_segment(rel.as_os_str().as_bytes()))
    })
}

fn is_contained_path(canonical_root: &Path, root: &Path, path: &Path) -> bool {
    path.canonicalize()
        .is_ok_and(|real| is_allowed_under(&real, canonical_root, root))
}

/// Linux appends `" (deleted)"` to `/proc/self/fd/N` when a file's dentry is
/// unlinked (for example by an atomic deploy) right after `open`; strip it
/// when the inode has no links or no literal `"... (deleted)"` path exists so
/// extension-based MIME lookup stays accurate even with other hard links.
fn strip_deleted(file: &File, path: PathBuf) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    if let Some(trimmed) = bytes.strip_suffix(b" (deleted)")
        && (file.metadata().is_ok_and(|m| m.nlink() == 0)
            || std::fs::symlink_metadata(&path).is_err())
    {
        return PathBuf::from(OsStr::from_bytes(trimmed));
    }
    path
}

fn expand(candidate: &str, request_path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(candidate.len() + request_path.len());
    let mut rest = candidate.as_bytes();
    while let Some(i) = rest.windows(6).position(|w| w == b"{path}") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(request_path);
        rest = &rest[i + 6..];
    }
    out.extend_from_slice(rest);
    // `{path}/index.html` for `/docs/` would otherwise give `//`.
    let mut collapsed = Vec::with_capacity(out.len());
    for &b in &out {
        if !(b == b'/' && collapsed.last() == Some(&b'/')) {
            collapsed.push(b);
        }
    }
    collapsed
}

fn join(root: &Path, request_path: &[u8]) -> PathBuf {
    let relative = request_path.strip_prefix(b"/").unwrap_or(request_path);
    root.join(OsStr::from_bytes(relative))
}

fn base_name(path: &[u8]) -> &[u8] {
    let trimmed = path.strip_suffix(b"/").unwrap_or(path);
    trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed)
}

fn is_missing(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename
    ) || e.raw_os_error() == Some(ENAMETOOLONG)
}

fn is_unusable_sidecar_error(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(ELOOP | ENXIO))
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    struct Site(PathBuf);

    impl Site {
        fn new(name: &str) -> Site {
            let root =
                std::env::temp_dir().join(format!("caph-files-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::create_dir_all(root.join("empty")).unwrap();
            fs::write(root.join("index.html"), "home").unwrap();
            fs::write(root.join("about.html"), "about").unwrap();
            fs::write(root.join("docs/index.html"), "docs").unwrap();
            fs::write(root.join("a b.txt"), "spaced").unwrap();
            Site(root)
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn body(resolution: Resolution) -> String {
        match resolution {
            Resolution::File(mut open) => {
                let mut text = String::new();
                io::Read::read_to_string(&mut open.file, &mut text).unwrap();
                text
            }
            other => format!("{other:?}"),
        }
    }

    const TRY: &[&str] = &["{path}", "{path}.html", "{path}/index.html"];

    fn resolve_with(site: &Site, try_files: &[&str], path: &str) -> Resolution {
        let try_files: Vec<String> = try_files.iter().map(|s| s.to_string()).collect();
        let index = vec!["index.html".to_owned()];
        resolve(
            &Options {
                root: &site.0,
                try_files: &try_files,
                index: &index,
            },
            path.as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn try_files_serves_pretty_urls_like_caddy() {
        let site = Site::new("try");
        assert_eq!(body(resolve_with(&site, TRY, "/")), "home");
        assert_eq!(body(resolve_with(&site, TRY, "/about")), "about");
        assert_eq!(body(resolve_with(&site, TRY, "/about.html")), "about");
        assert_eq!(
            body(resolve_with(&site, TRY, "/docs")),
            "docs",
            "rewritten, no redirect"
        );
        assert_eq!(body(resolve_with(&site, TRY, "/docs/")), "docs");
        assert_eq!(body(resolve_with(&site, TRY, "/a b.txt")), "spaced");
        assert!(matches!(
            resolve_with(&site, TRY, "/missing"),
            Resolution::NotFound
        ));
        assert!(
            matches!(resolve_with(&site, TRY, "/empty/"), Resolution::NotFound),
            "no listings"
        );
    }

    #[test]
    fn canonical_redirects_without_try() {
        let site = Site::new("canonical");
        assert!(matches!(
            resolve_with(&site, &[], "/docs"),
            Resolution::AddSlash
        ));
        assert_eq!(body(resolve_with(&site, &[], "/docs/")), "docs");
        assert!(matches!(
            resolve_with(&site, &[], "/about.html/"),
            Resolution::RemoveSlash
        ));
        assert!(matches!(
            resolve_with(&site, &[], "/about"),
            Resolution::NotFound
        ));
    }

    #[test]
    fn symlinks_may_not_leave_the_root() {
        let site = Site::new("symlink");
        let outside = site.0.with_extension("outside");
        fs::write(&outside, "secret").unwrap();
        symlink(&outside, site.0.join("escape.txt")).unwrap();
        symlink(site.0.join("about.html"), site.0.join("inside.txt")).unwrap();
        assert!(matches!(
            resolve_with(&site, TRY, "/escape.txt"),
            Resolution::NotFound
        ));
        // An out-of-root symlink must neither trigger RemoveSlash nor block
        // later try_files fallbacks.
        assert!(matches!(
            resolve_with(&site, &[], "/escape.txt/"),
            Resolution::NotFound
        ));
        assert_eq!(
            body(resolve_with(
                &site,
                &["{path}", "/index.html"],
                "/escape.txt"
            )),
            "home"
        );
        assert_eq!(body(resolve_with(&site, TRY, "/inside.txt")), "about");
        fs::remove_file(outside).unwrap();
    }

    #[test]
    fn unlinked_file_strips_linux_deleted_suffix_for_mime() {
        let site = Site::new("deleted");
        let target = site.0.join("page.html");
        fs::write(&target, "<p>hi</p>").unwrap();
        let file = File::open(&target).unwrap();
        fs::remove_file(&target).unwrap();
        let raw = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        let cleaned = strip_deleted(&file, raw);
        assert_eq!(
            crate::mime::content_type(&cleaned),
            "text/html; charset=utf-8"
        );
    }

    #[test]
    fn a_symlinked_root_is_followed() {
        let site = Site::new("rootlink");
        let current = site.0.with_extension("current");
        let _ = fs::remove_file(&current);
        symlink(&site.0, &current).unwrap();
        let index = vec!["index.html".to_owned()];
        let found = resolve(
            &Options {
                root: &current,
                try_files: &[],
                index: &index,
            },
            b"/about.html",
        )
        .unwrap();
        assert_eq!(body(found), "about");
        fs::remove_file(current).unwrap();
    }

    #[test]
    fn unreadable_directory_maps_permission_denied_to_not_found() {
        use std::os::unix::fs::PermissionsExt;

        let site = Site::new("perm");
        let locked = site.0.join("locked");
        fs::create_dir(&locked).unwrap();
        let secret = locked.join("secret.txt");
        fs::write(&secret, "hidden").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        // Only verify when the current UID cannot bypass mode 000 (non-root).
        let is_denied = fs::metadata(&secret)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
        if is_denied {
            assert!(matches!(
                resolve_with(&site, &[], "/locked/secret.txt"),
                Resolution::NotFound
            ));
        }

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn dotfiles_are_hidden_except_top_level_well_known() {
        let site = Site::new("dotfiles");
        fs::create_dir_all(site.0.join(".git")).unwrap();
        fs::write(site.0.join(".git/config"), "[core]\n").unwrap();
        fs::write(site.0.join(".env"), "SECRET=1\n").unwrap();
        fs::create_dir_all(site.0.join("sub/.well-known")).unwrap();
        fs::write(site.0.join("sub/.htpasswd"), "user:hash\n").unwrap();
        fs::write(site.0.join("sub/.well-known/info"), "nested\n").unwrap();
        fs::create_dir_all(site.0.join(".well-known")).unwrap();
        fs::write(site.0.join(".well-known/security.txt"), "Contact: sec\n").unwrap();
        fs::write(site.0.join(".well-known/.secret"), "nope\n").unwrap();
        // Symlink inside the root pointing to a hidden file must also fail closed.
        symlink(site.0.join(".env"), site.0.join("public-link.txt")).unwrap();

        for hidden in [
            "/.git/config",
            "/.git",
            "/.git/",
            "/.env",
            "/.env/",
            "/sub/.htpasswd",
            "/sub/.well-known/info",
            "/.well-known/.secret",
            "/public-link.txt",
        ] {
            assert!(
                matches!(resolve_with(&site, &[], hidden), Resolution::NotFound),
                "expected NotFound for {hidden}"
            );
            assert!(
                matches!(resolve_with(&site, TRY, hidden), Resolution::NotFound),
                "expected NotFound with try_files for {hidden}"
            );
        }

        // RFC 8615: top-level `/.well-known/...` remains accessible.
        assert_eq!(
            body(resolve_with(&site, &[], "/.well-known/security.txt")),
            "Contact: sec\n"
        );
        assert_eq!(
            body(resolve_with(&site, TRY, "/.well-known/security.txt")),
            "Contact: sec\n"
        );

        // A site root itself located under a dot-directory still serves normal files.
        let dot_parent = site.0.join(".hidden-root");
        fs::create_dir_all(&dot_parent).unwrap();
        fs::write(dot_parent.join("ok.txt"), "visible").unwrap();
        fs::write(dot_parent.join(".env"), "secret").unwrap();
        let index = vec!["index.html".to_owned()];
        let opts = Options {
            root: &dot_parent,
            try_files: &[],
            index: &index,
        };
        assert_eq!(body(resolve(&opts, b"/ok.txt").unwrap()), "visible");
        assert!(matches!(
            resolve(&opts, b"/.env").unwrap(),
            Resolution::NotFound
        ));
    }

    #[test]
    fn overlong_path_segment_maps_to_not_found_not_error() {
        let site = Site::new("nametoolong");
        let long = format!("/{}", "a".repeat(300));
        assert!(matches!(
            resolve_with(&site, &[], &long),
            Resolution::NotFound
        ));
        assert!(matches!(
            resolve_with(&site, TRY, &long),
            Resolution::NotFound
        ));
    }

    #[test]
    fn sidecars_follow_order_block_escapes_and_skip_already_compressed_files() {
        let site = Site::new("sidecars");
        fs::write(site.0.join("app.js"), "console.log('orig');").unwrap();
        fs::write(site.0.join("app.js.br"), "BROTLI_BYTES").unwrap();
        fs::write(site.0.join("app.js.gz"), "GZIP_BYTES").unwrap();
        fs::write(site.0.join("archive.tar.gz"), "RAW_TAR_GZ").unwrap();
        fs::write(site.0.join("archive.tar.gz.br"), "SHOULD_NOT_SERVE").unwrap();

        let outside = std::env::temp_dir().join(format!("caph-sidecar-out-{}", std::process::id()));
        fs::write(&outside, "SECRET_OUTSIDE").unwrap();
        fs::write(site.0.join("leak.js"), "safe").unwrap();
        symlink(&outside, site.0.join("leak.js.zst")).unwrap();
        fs::write(site.0.join("leak.js.gz"), "SAFE_GZ").unwrap();

        let index = vec!["index.html".to_owned()];
        let opts = Options {
            root: &site.0,
            try_files: &[],
            index: &index,
        };

        // Prefers first existing sidecar in caller order (.zst missing -> .br wins).
        let ResolvedWithSidecar::File {
            base,
            sidecar,
            rewritten,
        } = resolve_with_sidecar(&opts, b"/app.js", &["zst", "br", "gz"]).unwrap()
        else {
            panic!("expected file");
        };
        assert!(!rewritten);
        assert_eq!(base.len, 20);
        let (idx, mut sc) = sidecar.expect("br sidecar");
        assert_eq!(idx, 1);
        let mut buf = String::new();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "BROTLI_BYTES");

        // Symlink escape on .zst is refused and falls through safely to .gz.
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/leak.js", &["zst", "gz"]).unwrap()
        else {
            panic!("expected file");
        };
        let (idx, mut sc) = sidecar.expect("gz fallback");
        assert_eq!(idx, 1);
        let mut buf = String::new();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "SAFE_GZ");

        // Already-compressed files (.gz/.br/.zst) never pick up a sidecar.
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/archive.tar.gz", &["br", "gz"]).unwrap()
        else {
            panic!("expected file");
        };
        assert!(sidecar.is_none());

        // Same-length atomic replacement changes FileIdentity (inode).
        let ResolvedWithSidecar::File { base: before, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &[]).unwrap()
        else {
            panic!("expected file");
        };
        let replacement = site.0.join("app.js.tmp");
        fs::write(&replacement, "console.log('new!');").unwrap();
        fs::rename(&replacement, site.0.join("app.js")).unwrap();
        let ResolvedWithSidecar::File { base: after, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &[]).unwrap()
        else {
            panic!("expected file");
        };
        assert_eq!(before.len, after.len);
        assert_ne!(before.identity(), after.identity());

        let _ = fs::remove_file(&outside);
    }

    #[test]
    fn stale_sidecar_is_skipped_and_later_fresh_sidecar_still_selected() {
        use std::time::{Duration, UNIX_EPOCH};

        let site = Site::new("stale-sidecar");
        let base_path = site.0.join("app.js");
        let br_path = site.0.join("app.js.br");
        let gz_path = site.0.join("app.js.gz");
        fs::write(&base_path, "updated base").unwrap();
        fs::write(&br_path, "STALE_BR").unwrap();
        fs::write(&gz_path, "FRESH_GZ").unwrap();

        let t_old = UNIX_EPOCH + Duration::from_secs(1_700_000_050);
        let t_base = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
        File::options()
            .write(true)
            .open(&base_path)
            .unwrap()
            .set_modified(t_base)
            .unwrap();
        File::options()
            .write(true)
            .open(&br_path)
            .unwrap()
            .set_modified(t_old)
            .unwrap();
        // Equal mtime counts as fresh (not strictly older).
        File::options()
            .write(true)
            .open(&gz_path)
            .unwrap()
            .set_modified(t_base)
            .unwrap();

        let index = vec!["index.html".to_owned()];
        let opts = Options {
            root: &site.0,
            try_files: &[],
            index: &index,
        };

        // Only stale .br requested -> no sidecar.
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &["br"]).unwrap()
        else {
            panic!("expected file");
        };
        assert!(sidecar.is_none(), "stale .br must be skipped");

        // Stale .br followed by fresh .gz -> skips .br and serves .gz.
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &["br", "gz"]).unwrap()
        else {
            panic!("expected file");
        };
        let (idx, mut sc) = sidecar.expect("fresh gz sidecar");
        assert_eq!(idx, 1);
        let mut buf = String::new();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "FRESH_GZ");

        // Make .gz strictly older too -> falls back to uncompressed base.
        File::options()
            .write(true)
            .open(&gz_path)
            .unwrap()
            .set_modified(t_old)
            .unwrap();
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &["br", "gz"]).unwrap()
        else {
            panic!("expected file");
        };
        assert!(sidecar.is_none(), "all stale sidecars must be skipped");
    }

    #[test]
    fn file_identity_from_metadata_captures_ctime_changes() {
        use std::{
            os::unix::fs::PermissionsExt,
            time::{Duration, UNIX_EPOCH},
        };

        let site = Site::new("ctime-id");
        let target = site.0.join("about.html");
        let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        let before = FileIdentity::from_metadata(&fs::metadata(&target).unwrap()).unwrap();
        let index = vec!["index.html".to_owned()];
        let opts = Options {
            root: &site.0,
            try_files: &[],
            index: &index,
        };
        let ResolvedWithSidecar::File { base, .. } =
            resolve_with_sidecar(&opts, b"/about.html", &[]).unwrap()
        else {
            panic!("expected file");
        };
        assert_eq!(base.identity(), before);

        // Advance past at least one coarse kernel timestamp tick, then update
        // metadata (chmod) so Unix ctime changes while dev, ino, len, and mtime
        // stay identical.
        std::thread::sleep(Duration::from_millis(20));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        let after = FileIdentity::from_metadata(&fs::metadata(&target).unwrap()).unwrap();
        assert_eq!(before.dev, after.dev);
        assert_eq!(before.ino, after.ino);
        assert_eq!(before.len, after.len);
        assert_eq!(before.modified, after.modified);
        assert_ne!(
            (before.ctime_sec, before.ctime_nsec),
            (after.ctime_sec, after.ctime_nsec),
            "chmod must advance ctime"
        );
        assert_ne!(before, after);
    }

    #[test]
    fn rewritten_flag_distinguishes_try_files_rewrites_from_direct_and_index() {
        let site = Site::new("rewritten");
        let index = vec!["index.html".to_owned()];
        let no_try = Options {
            root: &site.0,
            try_files: &[],
            index: &index,
        };

        // Direct file and directory index without try_files are not rewritten.
        for path in [
            b"/about.html".as_slice(),
            b"/docs/".as_slice(),
            b"/".as_slice(),
        ] {
            let ResolvedWithSidecar::File { rewritten, .. } =
                resolve_with_sidecar(&no_try, path, &[]).unwrap()
            else {
                panic!("expected file for {:?}", std::str::from_utf8(path));
            };
            assert!(!rewritten, "expected rewritten=false for {path:?}");
        }

        let try_spa: Vec<String> = ["{path}", "{path}.html", "/index.html"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let with_try = Options {
            root: &site.0,
            try_files: &try_spa,
            index: &index,
        };

        // Direct file and directory matches through `{path}` are not rewritten.
        for path in [
            b"/about.html".as_slice(),
            b"/docs/".as_slice(),
            b"/".as_slice(),
        ] {
            let ResolvedWithSidecar::File { rewritten, .. } =
                resolve_with_sidecar(&with_try, path, &[]).unwrap()
            else {
                panic!("expected file for {:?}", std::str::from_utf8(path));
            };
            assert!(
                !rewritten,
                "expected rewritten=false on direct try_files match {path:?}"
            );
        }

        // Fallbacks (`/random -> /index.html`, `/missing/index.html -> /index.html`,
        // `/about -> /about.html`) all set rewritten=true.
        for path in [
            b"/random".as_slice(),
            b"/random/deep/route".as_slice(),
            b"/missing/index.html".as_slice(),
            b"/about".as_slice(),
        ] {
            let ResolvedWithSidecar::File { rewritten, .. } =
                resolve_with_sidecar(&with_try, path, &[]).unwrap()
            else {
                panic!("expected file for {:?}", std::str::from_utf8(path));
            };
            assert!(
                rewritten,
                "expected rewritten=true on try_files fallback {path:?}"
            );
        }
    }

    #[test]
    fn bad_sidecars_loop_socket_dir_and_zero_byte_fall_back_cleanly() {
        use std::os::unix::net::UnixListener;

        let site = Site::new("bad-sidecars");
        let index = vec!["index.html".to_owned()];
        let opts = Options {
            root: &site.0,
            try_files: &[],
            index: &index,
        };

        // 1. Looping symlink `app.js.br -> app.js.br` (ELOOP) next to valid
        // `app.js` and `app.js.gz` must not error; falls back to `.gz` or base.
        let app_js = site.0.join("app.js");
        fs::write(&app_js, "console.log('ok');").unwrap();
        symlink("app.js.br", site.0.join("app.js.br")).unwrap();
        fs::write(site.0.join("app.js.gz"), "GOOD_GZ").unwrap();

        assert!(
            open_sidecar(&site.0, &app_js, "br").unwrap().is_none(),
            "ELOOP sidecar must map to Ok(None)"
        );
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &["br"]).unwrap()
        else {
            panic!("expected base file");
        };
        assert!(sidecar.is_none(), "ELOOP .br falls back to base");

        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/app.js", &["br", "gz"]).unwrap()
        else {
            panic!("expected base file");
        };
        let (idx, mut sc) = sidecar.expect("falls through ELOOP .br to .gz");
        assert_eq!(idx, 1);
        let mut buf = String::new();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "GOOD_GZ");

        // 2. Unix socket (ENXIO), FIFO (!is_file, nonblocking), and directory
        // (!is_file) sidecars map cleanly to Ok(None).
        let sock_js = site.0.join("sock.js");
        fs::write(&sock_js, "console.log('sock');").unwrap();
        let _listener = UnixListener::bind(site.0.join("sock.js.br")).unwrap();
        fs::create_dir(site.0.join("sock.js.zst")).unwrap();
        fs::write(site.0.join("sock.js.gz"), "SOCK_GZ").unwrap();

        assert!(
            open_sidecar(&site.0, &sock_js, "br").unwrap().is_none(),
            "ENXIO socket sidecar must map to Ok(None)"
        );
        assert!(
            open_sidecar(&site.0, &sock_js, "zst").unwrap().is_none(),
            "directory sidecar must map to Ok(None)"
        );
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/sock.js", &["br", "zst", "gz"]).unwrap()
        else {
            panic!("expected base file");
        };
        let (idx, mut sc) = sidecar.expect("falls through socket and dir to .gz");
        assert_eq!(idx, 2);
        buf.clear();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "SOCK_GZ");

        let fifo_js = site.0.join("fifo.js");
        fs::write(&fifo_js, "console.log('fifo');").unwrap();
        let fifo_br = site.0.join("fifo.js.br");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_br)
                .status()
                .unwrap()
                .success()
        );
        fs::write(site.0.join("fifo.js.gz"), "FIFO_GZ").unwrap();
        assert!(
            open_sidecar(&site.0, &fifo_js, "br").unwrap().is_none(),
            "FIFO sidecar must map to Ok(None) without blocking"
        );
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/fifo.js", &["br", "gz"]).unwrap()
        else {
            panic!("expected base file");
        };
        let (idx, mut sc) = sidecar.expect("falls through FIFO to .gz");
        assert_eq!(idx, 1);
        buf.clear();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "FIFO_GZ");

        // 3. Zero byte `zero.js.br` next to nonempty `zero.js` is skipped in
        // favor of `.gz` (or base when only `.br` is requested).
        let zero_js = site.0.join("zero.js");
        fs::write(&zero_js, "console.log('nonempty');").unwrap();
        fs::write(site.0.join("zero.js.br"), b"").unwrap();
        fs::write(site.0.join("zero.js.gz"), "ZERO_FALLBACK_GZ").unwrap();

        assert!(
            open_sidecar(&site.0, &zero_js, "br").unwrap().is_none(),
            "0 byte sidecar must map to Ok(None)"
        );
        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/zero.js", &["br"]).unwrap()
        else {
            panic!("expected base file");
        };
        assert!(sidecar.is_none(), "0 byte .br falls back to base");

        let ResolvedWithSidecar::File { sidecar, .. } =
            resolve_with_sidecar(&opts, b"/zero.js", &["br", "gz"]).unwrap()
        else {
            panic!("expected base file");
        };
        let (idx, mut sc) = sidecar.expect("falls through 0 byte .br to .gz");
        assert_eq!(idx, 1);
        buf.clear();
        io::Read::read_to_string(&mut sc.file, &mut buf).unwrap();
        assert_eq!(buf, "ZERO_FALLBACK_GZ");

        // 4. Zero byte base `empty.txt` with nonempty `empty.txt.gz` skips sidecars.
        fs::write(site.0.join("empty.txt"), b"").unwrap();
        fs::write(site.0.join("empty.txt.gz"), "GZIP_OF_EMPTY").unwrap();
        let ResolvedWithSidecar::File { base, sidecar, .. } =
            resolve_with_sidecar(&opts, b"/empty.txt", &["gz"]).unwrap()
        else {
            panic!("expected empty base file");
        };
        assert_eq!(base.len, 0);
        assert!(sidecar.is_none(), "0 byte base must skip sidecars");
    }
}
