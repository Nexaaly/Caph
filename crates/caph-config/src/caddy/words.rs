//! Caddy path matchers, snippets, placeholders and Caphfile quoting.
//! Only known placeholders are translated; literal values stay literal.

use super::{ConfigError, Dir, Tok, unsupported};
use std::collections::HashMap;

/// Inlines `import snippet` lines.
pub(super) fn expand_snippets(
    dirs: &[Dir],
    snippets: &HashMap<String, Vec<Dir>>,
    depth: usize,
) -> Result<Vec<Dir>, ConfigError> {
    let mut out = Vec::new();
    for d in dirs {
        if d.name.text == "import" {
            let name = d
                .args
                .first()
                .ok_or_else(|| ConfigError::at(&d.name.pos, "`import` needs a name"))?;
            let body = snippets.get(&name.text).ok_or_else(|| {
                ConfigError::at(&name.pos, format!("no snippet named `{}`", name.text))
            })?;
            if depth > 8 || d.args.len() > 1 {
                return Err(unsupported(
                    name,
                    "snippet arguments or deep snippet nesting",
                ));
            }
            out.extend(expand_snippets(body, snippets, depth + 1)?);
        } else {
            let mut d = d.clone();
            if let Some(block) = &d.block {
                d.block = Some(expand_snippets(block, snippets, depth)?);
            }
            out.push(d);
        }
    }
    Ok(out)
}

/// Paths of a named matcher: `@name path /a /b`, `@name /a`, or a block
/// holding only `path` lines.
pub(super) fn matcher_paths(d: &Dir) -> Result<Vec<String>, ConfigError> {
    let mut paths = Vec::new();
    let mut take = |name: &Tok, args: &[Tok]| -> Result<(), ConfigError> {
        match name.text.as_str() {
            "path" => paths.extend(args.iter().map(|a| a.text.clone())),
            t if t.starts_with('/') => {
                paths.push(t.to_owned());
                paths.extend(args.iter().map(|a| a.text.clone()));
            }
            other => return Err(unsupported(name, &format!("the `{other}` matcher"))),
        }
        Ok(())
    };
    match (d.args.split_first(), &d.block) {
        (Some((kind, rest)), None) => take(kind, rest)?,
        (None, Some(block)) => {
            for line in block {
                take(&line.name, &line.args)?;
            }
        }
        _ => return Err(ConfigError::at(&d.name.pos, "unexpected matcher form")),
    }
    if paths.is_empty() {
        return Err(ConfigError::at(&d.name.pos, "matcher without paths"));
    }
    Ok(paths)
}

/// A directive's own matcher (`*`, `/path`, `@name`) and its other arguments.
pub(super) fn split_matcher<'a>(
    args: &'a [Tok],
    matchers: &HashMap<String, Vec<String>>,
) -> Result<(Option<Vec<String>>, &'a [Tok]), ConfigError> {
    match args.first() {
        Some(t) if !t.quoted && t.text == "*" => Ok((None, &args[1..])),
        Some(t) if !t.quoted && t.text.starts_with('/') => {
            Ok((Some(vec![t.text.clone()]), &args[1..]))
        }
        Some(t) if !t.quoted && t.text.starts_with('@') => {
            let paths = matchers
                .get(&t.text[1..])
                .ok_or_else(|| ConfigError::at(&t.pos, format!("no matcher named `{}`", t.text)))?;
            Ok((Some(paths.clone()), &args[1..]))
        }
        _ => Ok((None, args)),
    }
}

/// A `handle` matcher and a directive matcher cannot both narrow a route:
/// Caphfile routes have one path list.
pub(super) fn combine(
    inherited: Option<&[String]>,
    own: Option<&[String]>,
    name: &Tok,
) -> Result<Option<Vec<String>>, ConfigError> {
    match (inherited, own) {
        (Some(_), Some(_)) => Err(unsupported(name, "a matcher inside a matched `handle`")),
        (Some(paths), None) | (None, Some(paths)) => Ok(Some(paths.to_vec())),
        (None, None) => Ok(None),
    }
}

pub(super) fn file_server_root(d: &Dir) -> Result<Option<String>, ConfigError> {
    Ok(d.block
        .iter()
        .flatten()
        .find(|o| o.name.text == "root")
        .and_then(|o| o.args.first())
        .map(|a| a.text.clone()))
}

pub(super) fn prefix(paths: &Option<Vec<String>>) -> String {
    match paths {
        Some(paths) => paths.iter().map(|p| format!("{} ", quote(p))).collect(),
        None => String::new(),
    }
}

/// Caddy placeholders to Caphfile ones; `{$ENV}` passes through unchanged.
pub(super) fn placeholders(tok: &Tok) -> Result<String, ConfigError> {
    let mut out = String::new();
    let mut rest = tok.text.as_str();
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}').map(|e| start + e) else {
            break;
        };
        out.push_str(&rest[..start]);
        let name = &rest[start + 1..end];
        let mapped = match name {
            "uri" | "http.request.uri" => "{uri}",
            "path" | "http.request.uri.path" => "{path}",
            "query" | "http.request.uri.query" => "{query}",
            "host" | "http.request.host" => "{host}",
            "scheme" | "http.request.scheme" => "{scheme}",
            "remote_host" | "http.request.remote.host" => "{remoteHost}",
            env if env.starts_with('$') => &rest[start..=end],
            other => return Err(unsupported(tok, &format!("the placeholder `{{{other}}}`"))),
        };
        out.push_str(mapped);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Quotes a Caphfile word when it has to be.
pub(super) fn quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text != "{"
        && text != "}"
        && !text.starts_with('#')
        && !text
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\');
    if plain {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
