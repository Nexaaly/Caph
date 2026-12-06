//! `import`: pulls site blocks in from other files, such as one file per
//! customer (`import /etc/caph/sites/*.caph`).
//!
//! - Paths are relative to the importing file's directory.
//! - A glob may use `*` and `?` in the file name only; matches are read in
//!   sorted order and, as in a shell, `*` does not match a leading dot, so
//!   editor swap files and `.tmp` renames stay out. A glob matching nothing is
//!   fine (an empty customer directory); a plain path that is missing is an
//!   error.
//! - Imported files hold sites and further imports, never global options.
//! - Import cycles and nesting deeper than [`MAX_DEPTH`] are errors.

use std::path::{Path, PathBuf};

use crate::{ConfigError, Pos, lexer, parse::Document};

const MAX_DEPTH: usize = 8;

/// Parses `source` and everything it imports into one document.
pub fn load(
    file: &str,
    source: &str,
    base: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Document, ConfigError> {
    let mut stack = Vec::new();
    load_nested(file, source, base, env, &mut stack)
}

fn load_nested(
    file: &str,
    source: &str,
    base: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
    stack: &mut Vec<PathBuf>,
) -> Result<Document, ConfigError> {
    let mut document = crate::parse::parse(lexer::tokenize(file, source, env)?)?;
    document.sources.push(crate::model::Source {
        file: file.to_owned(),
        text: source.to_owned(),
    });
    for import in std::mem::take(&mut document.imports) {
        if stack.len() >= MAX_DEPTH {
            return Err(ConfigError::at(
                &import.pos,
                format!("imports nest deeper than {MAX_DEPTH} files"),
            ));
        }
        for path in expand(&import.text, base, &import.pos)? {
            let canonical = path
                .canonicalize()
                .map_err(|e| ConfigError::at(&import.pos, format!("{}: {e}", path.display())))?;
            if stack.contains(&canonical) {
                return Err(ConfigError::at(
                    &import.pos,
                    format!("{} imports itself", path.display()),
                ));
            }
            let text = std::fs::read_to_string(&path).map_err(|e| {
                ConfigError::at(&import.pos, format!("cannot read {}: {e}", path.display()))
            })?;
            stack.push(canonical);
            let name = path.display().to_string();
            let child = load_nested(&name, &text, path.parent(), env, stack)?;
            stack.pop();
            if let Some(first) = child.global.first() {
                return Err(ConfigError::at(
                    &first.name.pos,
                    "global options belong in the main Caphfile, not in an imported file",
                ));
            }
            document.sites.extend(child.sites);
            document.sources.extend(child.sources);
        }
    }
    Ok(document)
}

/// The files an import names, sorted.
fn expand(pattern: &str, base: Option<&Path>, pos: &Pos) -> Result<Vec<PathBuf>, ConfigError> {
    let path = Path::new(pattern);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.ok_or_else(|| {
            ConfigError::at(
                pos,
                "an import in a config given as text needs an absolute path",
            )
        })?
        .join(path)
    };
    let (dir, name) = match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
        (Some(dir), Some(name)) => (dir, name),
        _ => {
            return Err(ConfigError::at(
                pos,
                format!("invalid import path `{pattern}`"),
            ));
        }
    };
    if dir.to_str().is_some_and(|d| d.contains(['*', '?', '['])) {
        return Err(
            ConfigError::at(pos, "wildcards are only allowed in the file name")
                .with_hint("like: import /etc/caph/sites/*.caph"),
        );
    }
    if !name.contains(['*', '?']) {
        if !path.is_file() {
            return Err(ConfigError::at(
                pos,
                format!("{} does not exist", path.display()),
            ));
        }
        return Ok(vec![path]);
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(ConfigError::at(
                pos,
                format!("cannot read {}: {e}", dir.display()),
            ));
        }
    };
    let mut matches = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(candidate) = file_name.to_str() else {
            continue;
        };
        if candidate.starts_with('.') && !name.starts_with('.') {
            continue;
        }
        if glob_match(name.as_bytes(), candidate.as_bytes()) && entry.path().is_file() {
            matches.push(entry.path());
        }
    }
    matches.sort();
    Ok(matches)
}

/// `*` matches any run of characters, `?` exactly one; everything else literally.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where the last `*` was, and how much text it has swallowed so far.
    let mut backtrack: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                backtrack = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match backtrack {
                Some((star, swallowed)) => {
                    p = star + 1;
                    t = swallowed + 1;
                    backtrack = Some((star, swallowed + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn globs_like_a_shell() {
        assert!(glob_match(b"*.caph", b"acme.caph"));
        assert!(glob_match(b"c-*.caph", b"c-1234.caph"));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"*a*b*", b"xaybz"));
        assert!(!glob_match(b"*.caph", b"acme.caph.bak"));
        assert!(!glob_match(b"a?c", b"ac"));
        assert!(!glob_match(b"c-*.caph", b"d-1.caph"));
    }

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("caph-import-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sites")).unwrap();
        Dir(d)
    }

    fn load_main(dir: &Dir, main: &str) -> Result<Document, ConfigError> {
        let path = dir.0.join("Caphfile");
        fs::write(&path, main).unwrap();
        load(&path.display().to_string(), main, Some(&dir.0), &|_| None)
    }

    #[test]
    fn imports_sites_in_sorted_order_and_skips_hidden_files() {
        let d = dir("sorted");
        fs::write(
            d.0.join("sites/b.caph"),
            "http://b.test {\n  respond b\n}\n",
        )
        .unwrap();
        fs::write(
            d.0.join("sites/a.caph"),
            "http://a.test {\n  respond a\n}\nimport ../extra.caph\n",
        )
        .unwrap();
        fs::write(d.0.join("sites/.b.caph.swp"), "garbage {").unwrap();
        fs::write(d.0.join("sites/notes.txt"), "not a site").unwrap();
        fs::write(
            d.0.join("extra.caph"),
            "http://extra.test {\n  respond x\n}\n",
        )
        .unwrap();
        let doc = load_main(
            &d,
            "http://main.test {\n  respond m\n}\nimport sites/*.caph\n",
        )
        .unwrap();
        let names: Vec<&str> = doc
            .sites
            .iter()
            .map(|s| s.addresses[0].text.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "http://main.test",
                "http://a.test",
                "http://extra.test",
                "http://b.test"
            ]
        );
        assert!(
            doc.sites[1].addresses[0].pos.file.ends_with("sites/a.caph"),
            "errors name the imported file"
        );
        // Every file read is kept, as read, for status to compare with disk.
        let files: Vec<&str> = doc
            .sources
            .iter()
            .map(|s| s.file.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(files, ["Caphfile", "a.caph", "extra.caph", "b.caph"]);
        assert!(doc.sources[3].text.contains("respond b"));
    }

    #[test]
    fn empty_globs_are_fine_but_missing_files_are_not() {
        let d = dir("missing");
        assert!(
            load_main(&d, "import sites/*.caph\n")
                .unwrap()
                .sites
                .is_empty()
        );
        assert!(
            load_main(&d, "import nowhere/*.caph\n")
                .unwrap()
                .sites
                .is_empty()
        );
        let err = load_main(&d, "import sites/missing.caph\n").unwrap_err();
        assert!(err.message.contains("does not exist"), "{err}");
        assert!(
            load_main(&d, "import */x.caph\n").is_err(),
            "wildcard in a directory"
        );
        assert!(load("text", "import relative.caph\n", None, &|_| None).is_err());
    }

    #[test]
    fn cycles_and_global_options_are_rejected() {
        let d = dir("cycle");
        fs::write(d.0.join("sites/a.caph"), "import b.caph\n").unwrap();
        fs::write(d.0.join("sites/b.caph"), "import a.caph\n").unwrap();
        let err = load_main(&d, "import sites/a.caph\n").unwrap_err();
        assert!(
            err.message.contains("imports itself") || err.message.contains("deeper"),
            "{err}"
        );
        fs::write(d.0.join("sites/g.caph"), "{\n  http_port 81\n}\n").unwrap();
        let err = load_main(&d, "import sites/g.caph\n").unwrap_err();
        assert!(err.message.contains("main Caphfile"), "{err}");
    }
}
