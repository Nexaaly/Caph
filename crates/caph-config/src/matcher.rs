//! Path matchers and value templates.
//!
//! Path patterns (matched ASCII-case-insensitively against the canonical path,
//! like Caddy): `/exact`, `/prefix/*` (matches `/prefix/` and below, not
//! `/prefix`), and `*.suffix`. An empty matcher matches every path.
//!
//! Templates are strings with placeholders: `{uri}` `{path}` `{query}`
//! `{host}` `{scheme}` `{remote_host}`. Placeholders render from values that
//! are already validated or percent-encoded, so a rendered template can never
//! contain CR, LF or NUL and is safe as a header value or Location.

use std::fmt::Write as _;

use crate::{ConfigError, Pos};

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PathMatcher {
    patterns: Vec<Pattern>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Pattern {
    Exact(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
}

impl PathMatcher {
    pub fn any() -> PathMatcher {
        PathMatcher::default()
    }

    pub fn is_any(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Human-readable summary of the matched paths (for `caph status`).
    pub fn summary(&self) -> String {
        if self.patterns.is_empty() {
            return "*".to_owned();
        }
        let mut out = String::new();
        for (i, pattern) in self.patterns.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            match pattern {
                Pattern::Exact(exact) => out.push_str(&String::from_utf8_lossy(exact)),
                Pattern::Prefix(prefix) => {
                    out.push_str(&String::from_utf8_lossy(prefix));
                    out.push('*');
                }
                Pattern::Suffix(suffix) => {
                    out.push('*');
                    out.push_str(&String::from_utf8_lossy(suffix));
                }
            }
        }
        out
    }

    pub fn parse(patterns: &[(&str, &Pos)]) -> Result<PathMatcher, ConfigError> {
        let mut out = Vec::with_capacity(patterns.len());
        for &(text, pos) in patterns {
            let lower = text.to_ascii_lowercase().into_bytes();
            let stars = lower.iter().filter(|&&b| b == b'*').count();
            let pattern = match (stars, lower.first(), lower.last()) {
                (0, Some(b'/'), _) => Pattern::Exact(lower),
                (1, Some(b'/'), Some(b'*')) => Pattern::Prefix(lower[..lower.len() - 1].to_vec()),
                (1, Some(b'*'), _) if lower.len() > 1 => Pattern::Suffix(lower[1..].to_vec()),
                _ => {
                    return Err(
                        ConfigError::at(pos, format!("unsupported path pattern `{text}`"))
                            .with_hint("use /exact, /prefix/* or *.suffix"),
                    );
                }
            };
            out.push(pattern);
        }
        Ok(PathMatcher { patterns: out })
    }

    /// Whether every path `other` matches is matched by `self` too. Only
    /// certain answers are `true`: a `false` may still overlap.
    pub fn covers(&self, other: &PathMatcher) -> bool {
        if self.is_any() {
            return true;
        }
        !other.is_any()
            && other.patterns.iter().all(|q| {
                self.patterns.iter().any(|p| match (p, q) {
                    (Pattern::Exact(e), Pattern::Exact(f)) => e == f,
                    (Pattern::Prefix(a), Pattern::Exact(b) | Pattern::Prefix(b)) => {
                        b.starts_with(a)
                    }
                    (Pattern::Suffix(s), Pattern::Exact(t) | Pattern::Suffix(t)) => t.ends_with(s),
                    _ => false,
                })
            })
    }

    /// `path` is the canonical (decoded, normalized) request path.
    pub fn matches(&self, path: &[u8]) -> bool {
        self.patterns.is_empty()
            || self.patterns.iter().any(|p| match p {
                Pattern::Exact(e) => path.eq_ignore_ascii_case(e),
                Pattern::Prefix(prefix) => {
                    path.len() >= prefix.len() && path[..prefix.len()].eq_ignore_ascii_case(prefix)
                }
                Pattern::Suffix(suffix) => {
                    path.len() >= suffix.len()
                        && path[path.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                }
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(String),
    Var(Var),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Uri,
    Path,
    Query,
    Host,
    Scheme,
    RemoteHost,
}

impl Var {
    fn named(name: &str) -> Option<Var> {
        Some(match name {
            "uri" => Var::Uri,
            "path" => Var::Path,
            "query" => Var::Query,
            "host" => Var::Host,
            "scheme" => Var::Scheme,
            "remoteHost" | "remote_host" => Var::RemoteHost,
            _ => return None,
        })
    }
}

/// The request values a template may reference, already safe to emit.
pub struct RequestVars<'a> {
    /// Percent-encoded canonical path.
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// Lowercase host without port.
    pub host: &'a str,
    pub scheme: &'a str,
    pub remote_host: &'a str,
}

impl Template {
    pub const VARIABLES: &'static [&'static str] = &[
        "uri",
        "path",
        "query",
        "host",
        "scheme",
        "remoteHost",
        "remote_host",
    ];

    pub fn parse(text: &str, pos: &Pos) -> Result<Template, ConfigError> {
        if text.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(ConfigError::at(
                pos,
                "control characters are not allowed here",
            ));
        }
        let mut parts = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            let end = rest[start..]
                .find('}')
                .map(|e| start + e)
                .ok_or_else(|| ConfigError::at(pos, "unclosed `{` in value"))?;
            if start > 0 {
                parts.push(Part::Literal(rest[..start].to_owned()));
            }
            let name = &rest[start + 1..end];
            let Some(var) = Var::named(name) else {
                let mut err = ConfigError::at(pos, format!("unknown placeholder `{{{name}}}`"));
                if let Some(best) = crate::suggest::closest(name, Self::VARIABLES) {
                    err = err.with_hint(format!("did you mean `{{{best}}}`?"));
                }
                return Err(err);
            };
            parts.push(Part::Var(var));
            rest = &rest[end + 1..];
        }
        if !rest.is_empty() {
            parts.push(Part::Literal(rest.to_owned()));
        }
        Ok(Template { parts })
    }

    /// A response body: known placeholders render, and every other `{...}`
    /// stays literal, so JSON and CSS bodies need no escaping (Caddy's
    /// `respond` behaves the same way). Newlines are allowed.
    pub fn parse_body(text: &str) -> Template {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            literal.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let var = after
                .find('}')
                .and_then(|end| Var::named(&after[..end]).map(|var| (var, end)));
            match var {
                Some((var, end)) => {
                    if !literal.is_empty() {
                        parts.push(Part::Literal(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Var(var));
                    rest = &after[end + 1..];
                }
                None => {
                    literal.push('{');
                    rest = after;
                }
            }
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Template { parts }
    }

    /// The text when the template has no placeholders, so callers can skip rendering.
    pub fn as_literal(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [] => Some(""),
            [Part::Literal(text)] => Some(text),
            _ => None,
        }
    }

    pub fn literal(text: &str) -> Template {
        Template {
            parts: vec![Part::Literal(text.to_owned())],
        }
    }

    pub fn render(&self, vars: &RequestVars<'_>, out: &mut String) {
        for part in &self.parts {
            match part {
                Part::Literal(text) => out.push_str(text),
                Part::Var(Var::Uri) => {
                    out.push_str(vars.path);
                    if let Some(query) = vars.query {
                        let _ = write!(out, "?{query}");
                    }
                }
                Part::Var(Var::Path) => out.push_str(vars.path),
                Part::Var(Var::Query) => out.push_str(vars.query.unwrap_or("")),
                Part::Var(Var::Host) => out.push_str(vars.host),
                Part::Var(Var::Scheme) => out.push_str(vars.scheme),
                Part::Var(Var::RemoteHost) => out.push_str(vars.remote_host),
            }
        }
    }

    pub fn render_string(&self, vars: &RequestVars<'_>) -> String {
        let mut out = String::new();
        self.render(vars, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos() -> Pos {
        Pos {
            file: "G".into(),
            line: 1,
            col: 1,
        }
    }

    fn matcher(patterns: &[&str]) -> PathMatcher {
        let p = pos();
        PathMatcher::parse(&patterns.iter().map(|s| (*s, &p)).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn path_patterns_match_like_caddy() {
        let m = matcher(&["/api/cvr/*", "/api/waitlist"]);
        assert!(m.matches(b"/api/cvr/123"));
        assert!(m.matches(b"/API/Cvr/x"), "case-insensitive");
        assert!(m.matches(b"/api/cvr/"));
        assert!(!m.matches(b"/api/cvr"), "prefix/* needs the slash");
        assert!(m.matches(b"/api/waitlist"));
        assert!(!m.matches(b"/api/waitlist/x"));
        assert!(matcher(&["*.html"]).matches(b"/a/b.HTML"));
        assert!(matcher(&[]).matches(b"/anything"));
    }

    #[test]
    fn covers_only_what_it_surely_matches() {
        let any = PathMatcher::any();
        let api = matcher(&["/api/*"]);
        assert!(any.covers(&api) && any.covers(&any));
        assert!(!api.covers(&any));
        assert!(api.covers(&matcher(&["/api/users", "/api/v2/*"])));
        assert!(
            !api.covers(&matcher(&["/api/users", "/admin"])),
            "all, not some"
        );
        assert!(!api.covers(&matcher(&["/api"])), "prefix/* needs the slash");
        assert!(
            !api.covers(&matcher(&["*.json"])),
            "may overlap, not certain"
        );
        let html = matcher(&["*.html"]);
        assert!(html.covers(&matcher(&["/index.html", "*.page.html"])));
        assert!(!html.covers(&matcher(&["/docs/*"])));
        assert!(matcher(&["/a", "/b"]).covers(&matcher(&["/b"])));
    }

    #[test]
    fn rejects_unsupported_patterns() {
        let p = pos();
        for bad in ["/a/*/b", "api", "*", "/a**"] {
            assert!(PathMatcher::parse(&[(bad, &p)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn summary_formats_any_and_multiple_patterns() {
        assert_eq!(PathMatcher::any().summary(), "*");
        assert_eq!(matcher(&["/api/*"]).summary(), "/api/*");
        assert_eq!(
            matcher(&["/API/*", "/Login", "*.PHP"]).summary(),
            "/api/* /login *.php"
        );
    }

    #[test]
    fn templates_render_placeholders() {
        let t = Template::parse("https://example.org{uri}", &pos()).unwrap();
        let vars = RequestVars {
            path: "/a%20b",
            query: Some("x=1"),
            host: "www.example.org",
            scheme: "https",
            remote_host: "192.0.2.1",
        };
        assert_eq!(t.render_string(&vars), "https://example.org/a%20b?x=1");
        let t = Template::parse("{scheme}://{host}{path} from {remote_host}", &pos()).unwrap();
        assert_eq!(
            t.render_string(&vars),
            "https://www.example.org/a%20b from 192.0.2.1"
        );
    }

    #[test]
    fn template_errors_suggest_names() {
        let err = Template::parse("{urii}", &pos()).unwrap_err();
        assert_eq!(err.hint.as_deref(), Some("did you mean `{uri}`?"));
        assert!(Template::parse("a\nb", &pos()).is_err());
        assert!(Template::parse("{uri", &pos()).is_err());
    }

    #[test]
    fn bodies_render_known_placeholders_and_keep_other_braces() {
        let vars = RequestVars {
            path: "/a",
            query: None,
            host: "x.io",
            scheme: "https",
            remote_host: "::1",
        };
        let t = Template::parse_body("{\"ok\":true,\"host\":\"{host}\"} {nope} {");
        assert_eq!(
            t.render_string(&vars),
            "{\"ok\":true,\"host\":\"x.io\"} {nope} {"
        );
        assert_eq!(
            Template::parse_body("{{path}}").render_string(&vars),
            "{/a}"
        );
        assert_eq!(
            Template::parse_body("line\nbreak").as_literal(),
            Some("line\nbreak")
        );
        assert_eq!(Template::parse_body("").as_literal(), Some(""));
        assert_eq!(Template::parse_body("{uri}").as_literal(), None);
    }
}
