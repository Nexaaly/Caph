//! `caph import-caddy`: translates a Caddyfile into an equivalent Caphfile.
//!
//! Covers a practical production Caddyfile subset and its common neighbours: global
//! `email`/`acme_ca`/ports/storage, `encode`, `root` + `try_files` +
//! `file_server`, `reverse_proxy`, `respond`, `redir`, `rewrite`, `header`,
//! `tls`, named path matchers, `handle` blocks, snippets and `import`.
//! Anything else is an error at its Caddyfile line and column, never a silent
//! guess; things dropped on purpose (Caddy's TCP admin endpoint, `log`,
//! compression levels) come back as notes, which the output also carries as comments.
//!
//! Caddy evaluates directives in a fixed order rather than as written
//! (`redir`, `rewrite`, `handle`, `respond`, `reverse_proxy`, `file_server`),
//! and sorts same-named directives by path specificity. Caphfile routes run
//! in file order, so routes are emitted in Caddy's evaluation order.

use std::collections::HashMap;

use crate::{Coding, ConfigError, Pos};

mod parse;
mod proxy;
mod words;
use parse::{Dir, Item, Parser, Site, Tok, tokenize};
use words::{
    combine, expand_snippets, file_server_root, matcher_paths, placeholders, prefix, quote,
    split_matcher,
};

pub struct Translation {
    pub caphfile: String,
    pub notes: Vec<String>,
}

pub fn translate(file: &str, source: &str) -> Result<Translation, ConfigError> {
    let tokens = tokenize(file, source)?;
    let document = Parser { tokens, pos: 0 }.document()?;
    let mut t = Translator::default();
    let mut out = String::new();
    if let Some(global) = &document.global {
        let lines = t.global(global)?;
        if !lines.is_empty() {
            out.push_str("{\n");
            for line in lines {
                out.push_str(&format!("    {line}\n"));
            }
            out.push_str("}\n\n");
        }
    }
    let snippets: HashMap<String, Vec<Dir>> = document
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Snippet(name, body) => Some((name.clone(), body.clone())),
            _ => None,
        })
        .collect();
    for item in &document.items {
        match item {
            Item::Snippet(..) => {}
            Item::Import(path) => {
                let translated = path
                    .text
                    .replace(".caddy", ".caph")
                    .replace("Caddyfile", "Caphfile");
                t.notes.push(format!(
                    "{}: `import {}` became `import {translated}`; translate each imported file with `caph import-caddy`",
                    at(&path.pos),
                    path.text
                ));
                out.push_str(&format!("import {}\n\n", quote(&translated)));
            }
            Item::Site(site) => {
                out.push_str(&t.site(site, &snippets)?);
                out.push('\n');
            }
        }
    }
    let mut header = String::from("# Translated from a Caddyfile by `caph import-caddy`.\n");
    for note in &t.notes {
        header.push_str(&format!("# note: {note}\n"));
    }
    header.push('\n');
    Ok(Translation {
        caphfile: header + out.trim_end() + "\n",
        notes: t.notes,
    })
}

fn at(pos: &Pos) -> String {
    format!("{}:{}", pos.file, pos.line)
}

// ---------------------------------------------------------------- translation

#[derive(Default)]
struct Translator {
    notes: Vec<String>,
}

fn unsupported(tok: &Tok, what: &str) -> ConfigError {
    ConfigError::at(&tok.pos, format!("{what} is not supported by Caph"))
}

/// Routes of one scope, bucketed in Caddy's evaluation order.
#[derive(Default)]
struct Routes {
    redirects: Vec<String>,
    rewrites: Vec<String>,
    /// (sort key: first path length, None when unmatched; lines)
    handles: Vec<(Option<usize>, Vec<String>)>,
    responds: Vec<String>,
    proxies: Vec<String>,
    files: Vec<String>,
}

impl Routes {
    fn into_lines(mut self) -> Vec<String> {
        // Caddy sorts same-named directives: those with a path matcher by path
        // length (longest first), then those without one, stably.
        self.handles
            .sort_by_key(|(len, _)| std::cmp::Reverse(len.map_or(0, |l| l + 1)));
        let mut lines = self.redirects;
        lines.extend(self.rewrites);
        for (_, handle) in self.handles {
            lines.extend(handle);
        }
        lines.extend(self.responds);
        lines.extend(self.proxies);
        lines.extend(self.files);
        lines
    }
}

impl Translator {
    fn global(&mut self, dirs: &[Dir]) -> Result<Vec<String>, ConfigError> {
        let mut lines = Vec::new();
        for d in dirs {
            let args = || {
                d.args
                    .iter()
                    .map(|a| quote(&a.text))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            match d.name.text.as_str() {
                "email" | "acme_ca" | "acme_ca_root" | "http_port" | "https_port" => {
                    lines.push(format!("{} {}", crate::names::GLOBAL.preferred(&d.name.text), args()));
                }
                "admin" => self.notes.push(format!(
                    "{}: dropped `admin {}`: Caph's admin API is a Unix socket (global option `admin /path`)",
                    at(&d.name.pos),
                    args()
                )),
                "storage" => match (d.args.as_slice(), &d.block) {
                    ([kind, root], None) if kind.text == "file_system" => {
                        lines.push(format!("storage {}", quote(&root.text)));
                    }
                    ([kind], Some(block)) if kind.text == "file_system" => {
                        let root = block
                            .iter()
                            .find(|o| o.name.text == "root")
                            .and_then(|o| o.args.first())
                            .ok_or_else(|| ConfigError::at(&d.name.pos, "storage needs a root"))?;
                        lines.push(format!("storage {}", quote(&root.text)));
                    }
                    _ => return Err(unsupported(&d.name, "this storage module")),
                },
                "grace_period" => lines.push(format!("timeouts {{\n        grace {}\n    }}", args())),
                "auto_https" if args() == "off" => self.notes.push(format!(
                    "{}: dropped `auto_https off`: Caph only manages certificates for HTTPS site addresses, so use http:// addresses for plain sites",
                    at(&d.name.pos)
                )),
                _ => return Err(unsupported(&d.name, &format!("global option `{}`", d.name.text))),
            }
        }
        Ok(lines)
    }

    fn site(
        &mut self,
        site: &Site,
        snippets: &HashMap<String, Vec<Dir>>,
    ) -> Result<String, ConfigError> {
        let body = expand_snippets(&site.body, snippets, 0)?;
        let mut matchers: HashMap<String, Vec<String>> = HashMap::new();
        for d in &body {
            if let Some(name) = d.name.text.strip_prefix('@') {
                matchers.insert(name.to_owned(), matcher_paths(d)?);
            }
        }
        let mut site_lines = Vec::new();
        let mut scope = Scope {
            root: None,
            matchers: &matchers,
        };
        let routes = self.scope(&body, &mut scope, None, &mut site_lines)?;
        let names: Vec<String> = site.addresses.iter().map(|a| a.text.clone()).collect();
        let mut out = format!("{} {{\n", names.join(", "));
        for line in site_lines.into_iter().chain(routes.into_lines()) {
            for (i, part) in line.lines().enumerate() {
                let indent = if i == 0 { "    " } else { "" };
                out.push_str(&format!("{indent}{part}\n"));
            }
        }
        out.push_str("}\n");
        Ok(out)
    }

    /// Translates one scope (a site body or a `handle` body). Site-wide
    /// settings go to `site_lines`; routes come back bucketed.
    fn scope(
        &mut self,
        dirs: &[Dir],
        scope: &mut Scope<'_>,
        inherited: Option<&[String]>,
        site_lines: &mut Vec<String>,
    ) -> Result<Routes, ConfigError> {
        let mut routes = Routes::default();
        let mut try_files: Option<Vec<String>> = None;
        let mut file_server: Option<&Dir> = None;
        for d in dirs {
            if d.name.text.starts_with('@') {
                continue;
            }
            let (own, args) = split_matcher(&d.args, scope.matchers)?;
            let paths = combine(inherited, own.as_deref(), &d.name)?;
            match d.name.text.as_str() {
                "encode" => {
                    self.site_wide(inherited, d)?;
                    site_lines.push(self.encode(d, args)?);
                }
                "header" => {
                    if own.is_some() {
                        return Err(unsupported(&d.name, "a matcher on `header`"));
                    }
                    self.site_wide(inherited, d)?;
                    site_lines.extend(self.header(d, args)?);
                }
                "tls" => {
                    self.site_wide(inherited, d)?;
                    match args {
                        [cert, key] => site_lines.push(format!(
                            "tls {} {}",
                            quote(&cert.text),
                            quote(&key.text)
                        )),
                        [email] if email.text.contains('@') => self.notes.push(format!(
                            "{}: dropped `tls {}`; set the global `email` option instead",
                            at(&d.name.pos),
                            email.text
                        )),
                        _ => return Err(unsupported(&d.name, "this `tls` form")),
                    }
                }
                "log" => self.notes.push(format!(
                    "{}: dropped `log`; Caph always writes JSON access logs",
                    at(&d.name.pos)
                )),
                "root" => {
                    if own.is_some() {
                        return Err(unsupported(&d.name, "a matcher on `root`"));
                    }
                    let path = args
                        .first()
                        .ok_or_else(|| ConfigError::at(&d.name.pos, "`root` needs a path"))?;
                    scope.root = Some(path.text.clone());
                }
                "try_files" => {
                    if own.is_some() {
                        return Err(unsupported(&d.name, "a matcher on `try_files`"));
                    }
                    try_files = Some(args.iter().map(|a| a.text.clone()).collect());
                }
                "file_server" => {
                    if own.is_some() {
                        return Err(unsupported(&d.name, "a matcher on `file_server`"));
                    }
                    if let Some(first) = args.first() {
                        return Err(unsupported(first, &format!("`file_server {}`", first.text)));
                    }
                    file_server = Some(d);
                }
                "redir" => routes.redirects.push(self.redir(d, args, &paths)?),
                "rewrite" => {
                    let [to] = args else {
                        return Err(ConfigError::at(&d.name.pos, "`rewrite` takes one target"));
                    };
                    routes.rewrites.push(format!(
                        "rewrite {}{}",
                        prefix(&paths),
                        quote(&placeholders(to)?)
                    ));
                }
                "respond" => {
                    let rendered: Vec<String> = args.iter().map(|a| quote(&a.text)).collect();
                    routes
                        .responds
                        .push(format!("reply {}{}", prefix(&paths), rendered.join(" ")));
                }
                "reverse_proxy" => routes.proxies.push(self.reverse_proxy(d, args, &paths)?),
                "handle" => {
                    let block = d
                        .block
                        .as_ref()
                        .ok_or_else(|| ConfigError::at(&d.name.pos, "`handle` needs a block"))?;
                    let saved_root = scope.root.clone();
                    let inner = self.scope(block, scope, paths.as_deref(), site_lines)?;
                    scope.root = saved_root;
                    let key = own
                        .as_ref()
                        .and_then(|p| p.first())
                        .map(|p| p.trim_end_matches('*').len());
                    routes.handles.push((key, inner.into_lines()));
                }
                other => return Err(unsupported(&d.name, &format!("the `{other}` directive"))),
            }
        }
        match (file_server, try_files) {
            (Some(d), try_files) => {
                let root = file_server_root(d)?
                    .or(scope.root.clone())
                    .ok_or_else(|| ConfigError::at(&d.name.pos, "`file_server` needs a `root`"))?;
                let mut options = Vec::new();
                if let Some(candidates) = try_files {
                    let candidates: Result<Vec<String>, _> = candidates
                        .iter()
                        .map(|c| {
                            if c.contains('{') && c.replace("{path}", "").contains('{') {
                                Err(unsupported(&d.name, &format!("try_files candidate `{c}`")))
                            } else {
                                Ok(quote(c))
                            }
                        })
                        .collect();
                    options.push(format!("tryFiles {}", candidates?.join(" ")));
                }
                if let Some(index) = d.block.iter().flatten().find(|o| o.name.text == "index") {
                    options.push(format!(
                        "indexFiles {}",
                        index
                            .args
                            .iter()
                            .map(|a| quote(&a.text))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ));
                }
                for option in d.block.iter().flatten() {
                    if !matches!(option.name.text.as_str(), "index" | "root") {
                        return Err(unsupported(
                            &option.name,
                            &format!("file_server option `{}`", option.name.text),
                        ));
                    }
                }
                let head = format!(
                    "serveFiles {}{}",
                    prefix(&inherited.map(<[String]>::to_vec)),
                    quote(&root)
                );
                routes.files.push(if options.is_empty() {
                    head
                } else {
                    format!(
                        "{head} {{\n{}    }}",
                        options
                            .iter()
                            .map(|o| format!("        {o}\n"))
                            .collect::<String>()
                    )
                });
            }
            (None, Some(_)) => {
                let d = dirs
                    .iter()
                    .find(|d| d.name.text == "try_files")
                    .expect("seen above");
                return Err(unsupported(&d.name, "`try_files` without `file_server`"));
            }
            (None, None) => {}
        }
        Ok(routes)
    }

    fn site_wide(&self, inherited: Option<&[String]>, d: &Dir) -> Result<(), ConfigError> {
        match inherited {
            Some(_) => Err(unsupported(
                &d.name,
                &format!("`{}` inside a matched `handle`", d.name.text),
            )),
            None => Ok(()),
        }
    }

    fn encode(&mut self, d: &Dir, args: &[Tok]) -> Result<String, ConfigError> {
        let mut codings: Vec<&str> = Vec::new();
        let add = |tok: &Tok, codings: &mut Vec<&str>| -> Result<(), ConfigError> {
            let coding = Coding::parse(tok.text.as_bytes())
                .ok_or_else(|| unsupported(tok, &format!("encoding `{}`", tok.text)))?;
            if !codings.contains(&coding.token()) {
                codings.push(coding.token());
            }
            Ok(())
        };
        for a in args {
            add(a, &mut codings)?;
        }
        let mut minimum_length = None;
        for option in d.block.iter().flatten() {
            match (option.name.text.as_str(), option.args.as_slice()) {
                ("minimum_length", [n]) => minimum_length = Some(n.text.clone()),
                // `gzip 5`, `zstd better`: the format is kept, the level is ours to pick.
                ("gzip" | "zstd" | "br", levels) => {
                    add(&option.name, &mut codings)?;
                    if !levels.is_empty() {
                        self.notes.push(format!(
                            "{}: dropped the `{}` level: Caph picks its own",
                            at(&option.name.pos),
                            option.name.text
                        ));
                    }
                }
                _ => {
                    return Err(unsupported(
                        &option.name,
                        &format!("encode option `{}`", option.name.text),
                    ));
                }
            }
        }
        let mut line = String::from("compress");
        for coding in &codings {
            line.push(' ');
            line.push_str(coding);
        }
        if let Some(n) = minimum_length {
            line.push_str(&format!(" {{\n        minimumSize {n}\n    }}"));
        }
        Ok(line)
    }

    fn header(&mut self, d: &Dir, args: &[Tok]) -> Result<Vec<String>, ConfigError> {
        let mut lines = Vec::new();
        let mut one = |name: &Tok, values: &[Tok]| -> Result<(), ConfigError> {
            let mut field = name.text.clone();
            if let Some(rest) = field.strip_prefix('>') {
                field = rest.to_owned(); // deferred: our header rules apply last anyway
            }
            match values {
                [] => lines.push(format!("responseHeader {}", quote(&field))),
                [value] => lines.push(format!(
                    "responseHeader {} {}",
                    quote(&field),
                    quote(&placeholders(value)?)
                )),
                [value, _replacement, ..] => {
                    return Err(unsupported(value, "header value replacement"));
                }
            }
            Ok(())
        };
        match (args.split_first(), &d.block) {
            (Some((name, values)), None) => one(name, values)?,
            (None, Some(block)) => {
                for line in block {
                    one(&line.name, &line.args)?;
                }
            }
            _ => return Err(ConfigError::at(&d.name.pos, "unexpected `header` form")),
        }
        Ok(lines)
    }

    fn redir(
        &mut self,
        d: &Dir,
        args: &[Tok],
        paths: &Option<Vec<String>>,
    ) -> Result<String, ConfigError> {
        let (to, code) = match args {
            [to] => (to, None),
            [to, code] => (to, Some(code)),
            _ => {
                return Err(ConfigError::at(
                    &d.name.pos,
                    "`redir` takes a target and an optional code",
                ));
            }
        };
        let code = match code.map(|c| c.text.as_str()) {
            None => String::new(),
            Some(c @ ("permanent" | "temporary")) => format!(" {c}"),
            Some(c)
                if c.len() == 3 && c.starts_with('3') && c.bytes().all(|b| b.is_ascii_digit()) =>
            {
                format!(" {c}")
            }
            Some(c) => {
                return Err(unsupported(
                    code.expect("some"),
                    &format!("redirect code `{c}`"),
                ));
            }
        };
        Ok(format!(
            "redirect {}{}{code}",
            prefix(paths),
            quote(&placeholders(to)?)
        ))
    }
}

struct Scope<'m> {
    root: Option<String>,
    matchers: &'m HashMap<String, Vec<String>>,
}

#[cfg(test)]
mod tests;
