//! Caphfile tokens.
//!
//! Words are separated by whitespace; a newline ends a directive. `#` starts a
//! comment when it begins a token. `"..."` quotes a word (with `\"` and `\\`
//! escapes) so it may contain spaces. `{` and `}` open and close a block only
//! when they stand alone as a token, so placeholders such as `{uri}` stay
//! ordinary words. `{$NAME}` and `{$NAME:default}` are replaced with
//! environment variables while lexing; an unset variable without a default is
//! an error rather than an empty string.

use crate::{ConfigError, Pos};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Word,
    Open,
    Close,
    Newline,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: Kind,
    pub text: String,
    /// Quoted words are never treated as matchers, keywords or braces.
    pub quoted: bool,
    pub pos: Pos,
}

pub fn tokenize(
    file: &str,
    source: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<Token>, ConfigError> {
    let mut tokens = Vec::new();
    let mut chars = source.char_indices().peekable();
    let mut line = 1;
    let mut line_start = 0;
    while let Some(&(offset, ch)) = chars.peek() {
        let pos = Pos {
            file: file.into(),
            line,
            col: offset - line_start + 1,
        };
        match ch {
            '\n' => {
                chars.next();
                tokens.push(Token {
                    kind: Kind::Newline,
                    text: String::new(),
                    quoted: false,
                    pos,
                });
                line += 1;
                line_start = offset + 1;
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            '#' => {
                while let Some(&(_, c)) = chars.peek() {
                    if c == '\n' {
                        break;
                    }
                    chars.next();
                }
            }
            '"' => {
                chars.next();
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some((_, '"')) => break,
                        Some((_, '\\')) => match chars.next() {
                            Some((_, c @ ('"' | '\\'))) => text.push(c),
                            Some((_, 'n')) => text.push('\n'),
                            Some((_, 't')) => text.push('\t'),
                            _ => {
                                return Err(ConfigError::at(
                                    &pos,
                                    "unknown escape in quoted string",
                                ));
                            }
                        },
                        Some((_, '\n')) | None => {
                            return Err(ConfigError::at(&pos, "unterminated quoted string"));
                        }
                        Some((_, c)) => text.push(c),
                    }
                }
                let text = substitute_env(&text, &pos, env)?;
                tokens.push(Token {
                    kind: Kind::Word,
                    text,
                    quoted: true,
                    pos,
                });
            }
            _ => {
                let mut text = String::new();
                while let Some(&(_, c)) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    text.push(c);
                    chars.next();
                }
                let kind = match text.as_str() {
                    "{" => Kind::Open,
                    "}" => Kind::Close,
                    _ => Kind::Word,
                };
                let text = if kind == Kind::Word {
                    substitute_env(&text, &pos, env)?
                } else {
                    text
                };
                tokens.push(Token {
                    kind,
                    text,
                    quoted: false,
                    pos,
                });
            }
        }
    }
    Ok(tokens)
}

fn substitute_env(
    text: &str,
    pos: &Pos,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<String, ConfigError> {
    if !text.contains("{$") {
        return Ok(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{$") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| ConfigError::at(pos, "unterminated {$VARIABLE}"))?;
        let (name, default) = match after[..end].split_once(':') {
            Some((name, default)) => (name, Some(default)),
            None => (&after[..end], None),
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ConfigError::at(
                pos,
                format!("invalid environment variable name `{name}`"),
            ));
        }
        match env(name).or_else(|| default.map(str::to_owned)) {
            Some(value) => out.push_str(&value),
            None => {
                return Err(ConfigError::at(
                    pos,
                    format!("environment variable `{name}` is not set"),
                )
                .with_hint(format!("set it, or give a default: {{${name}:value}}")));
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lex(source: &str) -> Vec<(Kind, String)> {
        let env = |name: &str| (name == "PORT").then(|| "8080".to_owned());
        tokenize("Caphfile", source, &env)
            .unwrap()
            .into_iter()
            .map(|t| (t.kind, t.text))
            .collect()
    }

    #[test]
    fn splits_words_braces_and_lines() {
        use Kind::*;
        assert_eq!(
            lex("example.com {\n  proxy 127.0.0.1:{$PORT} # comment\n}\n"),
            vec![
                (Word, "example.com".into()),
                (Open, "{".into()),
                (Newline, String::new()),
                (Word, "proxy".into()),
                (Word, "127.0.0.1:8080".into()),
                (Newline, String::new()),
                (Close, "}".into()),
                (Newline, String::new()),
            ]
        );
    }

    #[test]
    fn placeholders_are_words_and_quotes_keep_spaces() {
        let tokens = tokenize("G", "redirect https://x{uri} \"a \\\"b\\\" c\"", &|_| None).unwrap();
        assert_eq!(tokens[1].text, "https://x{uri}");
        assert_eq!(tokens[1].kind, Kind::Word);
        assert_eq!(tokens[2].text, "a \"b\" c");
        assert!(tokens[2].quoted);
    }

    #[test]
    fn env_defaults_and_errors() {
        assert_eq!(
            lex("{$MISSING:fallback}"),
            vec![(Kind::Word, "fallback".into())]
        );
        let err = tokenize("G", "\n  {$MISSING}", &|_| None).unwrap_err();
        assert_eq!((err.pos.line, err.pos.col), (2, 3));
        assert!(err.message.contains("MISSING"));
        assert!(tokenize("G", "\"open", &|_| None).is_err());
    }
}
