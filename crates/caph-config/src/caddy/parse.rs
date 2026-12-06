//! Caddyfile tokens and syntax, with original source positions. This
//! parser accepts Caddy syntax; preferred Caphfile names belong to output.

use super::{ConfigError, Pos};

// ---------------------------------------------------------------- tokens

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Word,
    Open,
    Close,
    Newline,
}

#[derive(Clone, Debug)]
pub(super) struct Tok {
    pub(super) kind: Kind,
    pub(super) text: String,
    pub(super) quoted: bool,
    pub(super) pos: Pos,
}

/// Caddyfile tokens: whitespace-separated words, `"..."` with backslash
/// escapes, backtick raw strings, `#` comments at a token start, and braces
/// that stand alone. A trailing backslash continues the line.
pub(super) fn tokenize(file: &str, source: &str) -> Result<Vec<Tok>, ConfigError> {
    let mut tokens = Vec::new();
    let (mut line, mut col) = (1usize, 1usize);
    let mut chars = source.chars().peekable();
    let push = |tokens: &mut Vec<Tok>, kind, text: String, quoted, pos: Pos| {
        tokens.push(Tok {
            kind,
            text,
            quoted,
            pos,
        })
    };
    while let Some(&c) = chars.peek() {
        let pos = Pos {
            file: file.to_owned(),
            line,
            col,
        };
        let mut advance = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
            let c = chars.next();
            if c == Some('\n') {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            c
        };
        match c {
            '\n' => {
                advance(&mut chars);
                push(&mut tokens, Kind::Newline, String::new(), false, pos);
            }
            c if c.is_whitespace() => {
                advance(&mut chars);
            }
            '\\' => {
                advance(&mut chars);
                if chars.peek() == Some(&'\n') {
                    advance(&mut chars); // line continuation
                } else {
                    return Err(ConfigError::at(&pos, "stray backslash"));
                }
            }
            '#' => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    advance(&mut chars);
                }
            }
            '"' | '`' => {
                let close = c;
                advance(&mut chars);
                let mut text = String::new();
                loop {
                    match advance(&mut chars) {
                        Some(ch) if ch == close => break,
                        Some('\\') if close == '"' => match advance(&mut chars) {
                            Some(esc) => text.push(esc),
                            None => return Err(ConfigError::at(&pos, "unterminated string")),
                        },
                        Some(ch) => text.push(ch),
                        None => return Err(ConfigError::at(&pos, "unterminated string")),
                    }
                }
                push(&mut tokens, Kind::Word, text, true, pos);
            }
            _ => {
                let mut text = String::new();
                while chars.peek().is_some_and(|&c| !c.is_whitespace()) {
                    text.push(advance(&mut chars).expect("peeked"));
                }
                if text.starts_with("<<") {
                    return Err(ConfigError::at(&pos, "heredocs are not supported"));
                }
                let kind = match text.as_str() {
                    "{" => Kind::Open,
                    "}" => Kind::Close,
                    _ => Kind::Word,
                };
                push(&mut tokens, kind, text, false, pos);
            }
        }
    }
    Ok(tokens)
}

// ---------------------------------------------------------------- syntax

#[derive(Clone, Debug)]
pub(super) struct Dir {
    pub(super) name: Tok,
    pub(super) args: Vec<Tok>,
    pub(super) block: Option<Vec<Dir>>,
}

pub(super) struct Site {
    pub(super) addresses: Vec<Tok>,
    pub(super) body: Vec<Dir>,
}

pub(super) enum Item {
    Site(Site),
    Import(Tok),
    Snippet(String, Vec<Dir>),
}

pub(super) struct Document {
    pub(super) global: Option<Vec<Dir>>,
    pub(super) items: Vec<Item>,
}

pub(super) struct Parser {
    pub(super) tokens: Vec<Tok>,
    pub(super) pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += usize::from(t.is_some());
        t
    }

    fn skip_newlines(&mut self) {
        while self.peek().is_some_and(|t| t.kind == Kind::Newline) {
            self.pos += 1;
        }
    }

    pub(super) fn document(mut self) -> Result<Document, ConfigError> {
        self.skip_newlines();
        let mut global = None;
        if self.peek().is_some_and(|t| t.kind == Kind::Open) {
            let open = self.next().expect("peeked");
            global = Some(self.block(&open)?);
        }
        let mut items = Vec::new();
        loop {
            self.skip_newlines();
            let Some(first) = self.peek().cloned() else {
                break;
            };
            if first.kind != Kind::Word {
                return Err(ConfigError::at(
                    &first.pos,
                    format!("unexpected `{}`", first.text),
                ));
            }
            if first.text == "import" && !first.quoted {
                self.next();
                let path = self
                    .next()
                    .filter(|t| t.kind == Kind::Word)
                    .ok_or_else(|| ConfigError::at(&first.pos, "`import` needs a path"))?;
                items.push(Item::Import(path));
                continue;
            }
            let mut addresses = Vec::new();
            loop {
                match self.next() {
                    Some(t) if t.kind == Kind::Word => {
                        addresses.extend(t.text.split(',').filter(|p| !p.is_empty()).map(|p| Tok {
                            text: p.to_owned(),
                            ..t.clone()
                        }))
                    }
                    Some(t) if t.kind == Kind::Open => {
                        let body = self.block(&t)?;
                        let name = &addresses
                            .first()
                            .map(|a| a.text.clone())
                            .unwrap_or_default();
                        if let Some(snippet) =
                            name.strip_prefix('(').and_then(|n| n.strip_suffix(')'))
                        {
                            items.push(Item::Snippet(snippet.to_owned(), body));
                        } else {
                            items.push(Item::Site(Site { addresses, body }));
                        }
                        break;
                    }
                    Some(t) => {
                        return Err(
                            ConfigError::at(&t.pos, "expected `{` after the site address")
                                .with_hint("wrap the site's directives in braces"),
                        );
                    }
                    None => {
                        return Err(ConfigError::at(
                            &first.pos,
                            "expected `{` after the site address",
                        ));
                    }
                }
            }
        }
        Ok(Document { global, items })
    }

    /// Directives up to the `}` closing `open`.
    fn block(&mut self, open: &Tok) -> Result<Vec<Dir>, ConfigError> {
        let mut dirs = Vec::new();
        loop {
            self.skip_newlines();
            match self.next() {
                None => return Err(ConfigError::at(&open.pos, "this `{` is never closed")),
                Some(t) if t.kind == Kind::Close => return Ok(dirs),
                Some(t) if t.kind == Kind::Open => {
                    return Err(ConfigError::at(&t.pos, "a block needs a directive name"));
                }
                Some(name) => {
                    let mut args = Vec::new();
                    let mut block = None;
                    loop {
                        match self.peek().cloned() {
                            None => break,
                            Some(t) if t.kind == Kind::Newline => {
                                self.pos += 1;
                                break;
                            }
                            Some(t) if t.kind == Kind::Open => {
                                self.pos += 1;
                                block = Some(self.block(&t)?);
                                break;
                            }
                            Some(t) if t.kind == Kind::Close => break,
                            Some(t) => {
                                self.pos += 1;
                                args.push(t);
                            }
                        }
                    }
                    dirs.push(Dir { name, args, block });
                }
            }
        }
    }
}
