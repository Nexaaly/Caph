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

/// Maximum pattern byte length stored inline inside [`PathMatcher`] / [`Pattern`]
/// with zero heap indirections (keeps `PathMatcher` compact at 32 bytes).
const INLINE_PATTERN_CAP: usize = 30;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PathMatcher {
    kind: MatcherKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
enum MatcherKind {
    #[default]
    Any,
    ExactInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    PrefixInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    SuffixInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    ExactHeap(Box<[u8]>),
    PrefixHeap(Box<[u8]>),
    SuffixHeap(Box<[u8]>),
    Multi(Box<[Pattern]>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Pattern {
    ExactInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    PrefixInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    SuffixInline {
        len: u8,
        bytes: [u8; INLINE_PATTERN_CAP],
    },
    ExactHeap(Box<[u8]>),
    PrefixHeap(Box<[u8]>),
    SuffixHeap(Box<[u8]>),
}

#[derive(Clone, Copy)]
enum PatternRef<'a> {
    Exact(&'a [u8]),
    Prefix(&'a [u8]),
    Suffix(&'a [u8]),
}

#[inline]
fn pack_inline(src: &[u8]) -> [u8; INLINE_PATTERN_CAP] {
    let mut bytes = [0u8; INLINE_PATTERN_CAP];
    bytes[..src.len()].copy_from_slice(src);
    bytes
}

/// ASCII case-insensitive equality where `lower` is guaranteed to contain no
/// uppercase ASCII letters (`b'A'..=b'Z'`). Uses 8-byte SWAR comparison so
/// lowercase paths match in one pass and non-matching paths reject immediately
/// without a second scan.
#[inline]
fn eq_ignore_ascii_case_lower(input: &[u8], lower: &[u8]) -> bool {
    debug_assert_eq!(input.len(), lower.len());
    const CASE_MASK: u64 = !0x2020_2020_2020_2020;
    let (in_chunks, in_tail) = input.as_chunks::<8>();
    let (lo_chunks, lo_tail) = lower.as_chunks::<8>();
    for (&ic, &lc) in in_chunks.iter().zip(lo_chunks.iter()) {
        let diff = u64::from_le_bytes(ic) ^ u64::from_le_bytes(lc);
        if diff == 0 {
            continue;
        }
        if (diff & CASE_MASK) != 0 {
            return false;
        }
        for (&a, &b) in ic.iter().zip(lc.iter()) {
            let d = a ^ b;
            if d != 0 && !(d == 0x20 && b.is_ascii_lowercase()) {
                return false;
            }
        }
    }
    for (&a, &b) in in_tail.iter().zip(lo_tail.iter()) {
        let d = a ^ b;
        if d != 0 && !(d == 0x20 && b.is_ascii_lowercase()) {
            return false;
        }
    }
    true
}

impl Pattern {
    fn exact(lower: Vec<u8>) -> Pattern {
        if lower.len() <= INLINE_PATTERN_CAP {
            Pattern::ExactInline {
                len: lower.len() as u8,
                bytes: pack_inline(&lower),
            }
        } else {
            Pattern::ExactHeap(lower.into_boxed_slice())
        }
    }

    fn prefix(lower: &[u8]) -> Pattern {
        if lower.len() <= INLINE_PATTERN_CAP {
            Pattern::PrefixInline {
                len: lower.len() as u8,
                bytes: pack_inline(lower),
            }
        } else {
            Pattern::PrefixHeap(lower.to_vec().into_boxed_slice())
        }
    }

    fn suffix(lower: &[u8]) -> Pattern {
        if lower.len() <= INLINE_PATTERN_CAP {
            Pattern::SuffixInline {
                len: lower.len() as u8,
                bytes: pack_inline(lower),
            }
        } else {
            Pattern::SuffixHeap(lower.to_vec().into_boxed_slice())
        }
    }

    fn into_single_kind(self) -> MatcherKind {
        match self {
            Pattern::ExactInline { len, bytes } => MatcherKind::ExactInline { len, bytes },
            Pattern::PrefixInline { len, bytes } => MatcherKind::PrefixInline { len, bytes },
            Pattern::SuffixInline { len, bytes } => MatcherKind::SuffixInline { len, bytes },
            Pattern::ExactHeap(b) => MatcherKind::ExactHeap(b),
            Pattern::PrefixHeap(b) => MatcherKind::PrefixHeap(b),
            Pattern::SuffixHeap(b) => MatcherKind::SuffixHeap(b),
        }
    }

    #[inline]
    fn as_ref(&self) -> PatternRef<'_> {
        match self {
            Pattern::ExactInline { len, bytes } => PatternRef::Exact(&bytes[..*len as usize]),
            Pattern::PrefixInline { len, bytes } => PatternRef::Prefix(&bytes[..*len as usize]),
            Pattern::SuffixInline { len, bytes } => PatternRef::Suffix(&bytes[..*len as usize]),
            Pattern::ExactHeap(b) => PatternRef::Exact(b),
            Pattern::PrefixHeap(b) => PatternRef::Prefix(b),
            Pattern::SuffixHeap(b) => PatternRef::Suffix(b),
        }
    }

    #[inline]
    fn matches(&self, path: &[u8]) -> bool {
        match self.as_ref() {
            PatternRef::Exact(e) => path.len() == e.len() && eq_ignore_ascii_case_lower(path, e),
            PatternRef::Prefix(prefix) => {
                path.len() >= prefix.len()
                    && eq_ignore_ascii_case_lower(&path[..prefix.len()], prefix)
            }
            PatternRef::Suffix(suffix) => {
                path.len() >= suffix.len()
                    && eq_ignore_ascii_case_lower(&path[path.len() - suffix.len()..], suffix)
            }
        }
    }
}

impl PatternRef<'_> {
    fn write_summary(self, out: &mut String) {
        match self {
            PatternRef::Exact(exact) => out.push_str(&String::from_utf8_lossy(exact)),
            PatternRef::Prefix(prefix) => {
                out.push_str(&String::from_utf8_lossy(prefix));
                out.push('*');
            }
            PatternRef::Suffix(suffix) => {
                out.push('*');
                out.push_str(&String::from_utf8_lossy(suffix));
            }
        }
    }

    fn covers(self, other: PatternRef<'_>) -> bool {
        match (self, other) {
            (PatternRef::Exact(e), PatternRef::Exact(f)) => e == f,
            (PatternRef::Prefix(a), PatternRef::Exact(b) | PatternRef::Prefix(b)) => {
                b.starts_with(a)
            }
            (PatternRef::Suffix(s), PatternRef::Exact(t) | PatternRef::Suffix(t)) => t.ends_with(s),
            _ => false,
        }
    }
}

impl PathMatcher {
    #[inline]
    pub fn any() -> PathMatcher {
        PathMatcher::default()
    }

    #[inline]
    pub fn is_any(&self) -> bool {
        matches!(self.kind, MatcherKind::Any)
    }

    fn single_ref(&self) -> Option<PatternRef<'_>> {
        match &self.kind {
            MatcherKind::ExactInline { len, bytes } => {
                Some(PatternRef::Exact(&bytes[..*len as usize]))
            }
            MatcherKind::PrefixInline { len, bytes } => {
                Some(PatternRef::Prefix(&bytes[..*len as usize]))
            }
            MatcherKind::SuffixInline { len, bytes } => {
                Some(PatternRef::Suffix(&bytes[..*len as usize]))
            }
            MatcherKind::ExactHeap(b) => Some(PatternRef::Exact(b)),
            MatcherKind::PrefixHeap(b) => Some(PatternRef::Prefix(b)),
            MatcherKind::SuffixHeap(b) => Some(PatternRef::Suffix(b)),
            MatcherKind::Any | MatcherKind::Multi(_) => None,
        }
    }

    fn any_pattern_matches(&self, mut predicate: impl FnMut(PatternRef<'_>) -> bool) -> bool {
        match &self.kind {
            MatcherKind::Any => false,
            MatcherKind::Multi(patterns) => patterns.iter().any(|p| predicate(p.as_ref())),
            _ => self.single_ref().is_some_and(predicate),
        }
    }

    fn all_patterns_match(&self, mut predicate: impl FnMut(PatternRef<'_>) -> bool) -> bool {
        match &self.kind {
            MatcherKind::Any => true,
            MatcherKind::Multi(patterns) => patterns.iter().all(|p| predicate(p.as_ref())),
            _ => self.single_ref().is_none_or(predicate),
        }
    }

    /// Human-readable summary of the matched paths (for `caph status`).
    pub fn summary(&self) -> String {
        match &self.kind {
            MatcherKind::Any => "*".to_owned(),
            MatcherKind::Multi(patterns) => {
                let mut out = String::new();
                for (i, pattern) in patterns.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    pattern.as_ref().write_summary(&mut out);
                }
                out
            }
            _ => {
                let mut out = String::new();
                if let Some(p) = self.single_ref() {
                    p.write_summary(&mut out);
                }
                out
            }
        }
    }

    pub fn parse(patterns: &[(&str, &Pos)]) -> Result<PathMatcher, ConfigError> {
        let mut out = Vec::with_capacity(patterns.len());
        for &(text, pos) in patterns {
            let lower = text.to_ascii_lowercase().into_bytes();
            let stars = lower.iter().filter(|&&b| b == b'*').count();
            let pattern = match (stars, lower.first(), lower.last()) {
                (0, Some(b'/'), _) => Pattern::exact(lower),
                (1, Some(b'/'), Some(b'*')) => Pattern::prefix(&lower[..lower.len() - 1]),
                (1, Some(b'*'), _) if lower.len() > 1 => Pattern::suffix(&lower[1..]),
                _ => {
                    return Err(
                        ConfigError::at(pos, format!("unsupported path pattern `{text}`"))
                            .with_hint("use /exact, /prefix/* or *.suffix"),
                    );
                }
            };
            out.push(pattern);
        }
        let kind = match out.len() {
            0 => MatcherKind::Any,
            1 => out.pop().expect("len == 1").into_single_kind(),
            _ => MatcherKind::Multi(out.into_boxed_slice()),
        };
        Ok(PathMatcher { kind })
    }

    /// Whether every path `other` matches is matched by `self` too. Only
    /// certain answers are `true`: a `false` may still overlap.
    pub fn covers(&self, other: &PathMatcher) -> bool {
        if self.is_any() {
            return true;
        }
        !other.is_any() && other.all_patterns_match(|q| self.any_pattern_matches(|p| p.covers(q)))
    }

    /// `path` is the canonical (decoded, normalized) request path.
    #[inline]
    pub fn matches(&self, path: &[u8]) -> bool {
        match &self.kind {
            MatcherKind::Any => true,
            MatcherKind::ExactInline { len, bytes } => {
                let exact = &bytes[..*len as usize];
                path.len() == exact.len() && eq_ignore_ascii_case_lower(path, exact)
            }
            MatcherKind::PrefixInline { len, bytes } => {
                let prefix = &bytes[..*len as usize];
                path.len() >= prefix.len()
                    && eq_ignore_ascii_case_lower(&path[..prefix.len()], prefix)
            }
            MatcherKind::SuffixInline { len, bytes } => {
                let suffix = &bytes[..*len as usize];
                path.len() >= suffix.len()
                    && eq_ignore_ascii_case_lower(&path[path.len() - suffix.len()..], suffix)
            }
            MatcherKind::ExactHeap(exact) => {
                path.len() == exact.len() && eq_ignore_ascii_case_lower(path, exact)
            }
            MatcherKind::PrefixHeap(prefix) => {
                path.len() >= prefix.len()
                    && eq_ignore_ascii_case_lower(&path[..prefix.len()], prefix)
            }
            MatcherKind::SuffixHeap(suffix) => {
                path.len() >= suffix.len()
                    && eq_ignore_ascii_case_lower(&path[path.len() - suffix.len()..], suffix)
            }
            MatcherKind::Multi(patterns) => patterns.iter().any(|p| p.matches(path)),
        }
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

    #[test]
    fn specialized_path_matcher_layout_canonical_hash_and_differential_parity() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        assert_eq!(std::mem::size_of::<PathMatcher>(), 32);

        let hash_of = |m: &PathMatcher| -> u64 {
            let mut h = DefaultHasher::new();
            m.hash(&mut h);
            h.finish()
        };

        // Any / default / parse(&[]) are all identical and equal under Eq + Hash.
        let any_a = PathMatcher::any();
        let any_b = PathMatcher::default();
        let any_c = matcher(&[]);
        assert_eq!(any_a, any_b);
        assert_eq!(any_a, any_c);
        assert_eq!(hash_of(&any_a), hash_of(&any_c));

        // Case-insensitive parsing produces identical canonical inline/heap forms.
        let m1 = matcher(&["/BaseLine11"]);
        let m2 = matcher(&["/baseline11"]);
        assert_eq!(m1, m2);
        assert_eq!(hash_of(&m1), hash_of(&m2));

        // Exhaustive 256 x 256 byte-pair proof for eq_ignore_ascii_case_lower
        // (for every non-uppercase byte `b` in 0..=255 and every input byte `a`).
        for b in 0u8..=255 {
            let lo = b.to_ascii_lowercase();
            for a in 0u8..=255 {
                for len in [1usize, 7, 8, 9, 16, 17] {
                    let mut lhs = vec![b'x'; len];
                    let mut rhs = vec![b'x'; len];
                    lhs[len - 1] = a;
                    rhs[len - 1] = lo;
                    assert_eq!(
                        eq_ignore_ascii_case_lower(&lhs, &rhs),
                        lhs.eq_ignore_ascii_case(&rhs),
                        "mismatch len={len} a={a:#x} lo={lo:#x}"
                    );
                }
            }
        }

        // Reference scalar matcher for differential checks across empty, single
        // inline (<= 30 B), exact boundary (29/30/31/32 B), heap (> 30 B),
        // prefix, trailing-slash, suffix, wildcard, and multi-pattern shapes.
        fn reference_matches(patterns: &[&str], path: &[u8]) -> bool {
            if patterns.is_empty() {
                return true;
            }
            patterns.iter().any(|&raw| {
                let lower = raw.to_ascii_lowercase().into_bytes();
                if lower.starts_with(b"/") && lower.ends_with(b"*") {
                    let prefix = &lower[..lower.len() - 1];
                    path.len() >= prefix.len() && path[..prefix.len()].eq_ignore_ascii_case(prefix)
                } else if let Some(suffix) = lower.strip_prefix(b"*") {
                    path.len() >= suffix.len()
                        && path[path.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                } else {
                    path.eq_ignore_ascii_case(&lower)
                }
            })
        }

        let exact_29 = format!("/{}", "a".repeat(28));
        let exact_30 = format!("/{}", "a".repeat(29));
        let exact_31 = format!("/{}", "a".repeat(30));
        let prefix_30 = format!("/{}/*", "p".repeat(28));
        let prefix_31 = format!("/{}/*", "p".repeat(29));
        let suffix_30 = format!("*.{}", "s".repeat(29));
        let suffix_31 = format!("*.{}", "s".repeat(30));

        let pattern_sets: Vec<Vec<&str>> = vec![
            vec![],
            vec!["/"],
            vec!["/*"],
            vec!["/baseline11"],
            vec!["/api/"],
            vec!["/api/*"],
            vec!["*.html"],
            vec!["*.tar.gz"],
            vec![&exact_29],
            vec![&exact_30],
            vec![&exact_31],
            vec![&prefix_30],
            vec![&prefix_31],
            vec![&suffix_30],
            vec![&suffix_31],
            vec!["/api/*", "/baseline11"],
            vec![
                "/API/*", "/Health", "*.JSON", &exact_31, &prefix_31, &suffix_31,
            ],
        ];

        let exact_30_upper = format!("/{}", "A".repeat(29));
        let exact_31_upper = format!("/{}", "A".repeat(30));
        let prefix_30_hit = format!("/{}/sub", "P".repeat(28));
        let prefix_31_hit = format!("/{}/sub", "P".repeat(29));
        let suffix_30_hit = format!("/dir/file.{}", "S".repeat(29));
        let suffix_31_hit = format!("/dir/file.{}", "S".repeat(30));

        let probe_paths: Vec<&[u8]> = vec![
            b"",
            b"/",
            b"/baseline11",
            b"/BASELINE11",
            b"/baseline11/",
            b"/baseline11/extra",
            b"/baseline12",
            b"/api",
            b"/api/",
            b"/API/",
            b"/api/v1",
            b"/API/V1/Items",
            b"/health",
            b"/HEALTH",
            b"/a/b.html",
            b"/a/b.HTML",
            b"/a/b.htm",
            b"/x.json",
            b"/x.JSON",
            b"/archive.tar.gz",
            b"/archive.TAR.GZ",
            b"/[special]/{braces}/@`",
            exact_29.as_bytes(),
            exact_30.as_bytes(),
            exact_30_upper.as_bytes(),
            exact_31.as_bytes(),
            exact_31_upper.as_bytes(),
            prefix_30_hit.as_bytes(),
            prefix_31_hit.as_bytes(),
            suffix_30_hit.as_bytes(),
            suffix_31_hit.as_bytes(),
        ];

        for pats in &pattern_sets {
            let m = matcher(pats);
            for &path in &probe_paths {
                assert_eq!(
                    m.matches(path),
                    reference_matches(pats, path),
                    "mismatch for pats={pats:?} path={:?}",
                    String::from_utf8_lossy(path)
                );
            }
        }
    }
}
