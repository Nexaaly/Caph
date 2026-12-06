//! Caphfile syntax: tokens into an AST of site blocks and directives.
//!
//! ```text
//! document  := [ "{" NL directive* "}" NL ]  ( site | import )*
//! import    := "import" PATH NL
//! site      := address ( ","? address )* "{" NL directive* "}"
//! directive := WORD arg* [ "{" NL directive* "}" ] NL
//! ```
//!
//! This layer knows nothing about what directives mean; `compile.rs` does.

use crate::{
    ConfigError,
    lexer::{Kind, Token},
};

#[derive(Clone, Debug)]
pub struct Directive {
    pub name: Token,
    pub args: Vec<Token>,
    pub block: Option<Vec<Directive>>,
}

#[derive(Clone, Debug)]
pub struct SiteBlock {
    pub addresses: Vec<Token>,
    pub directives: Vec<Directive>,
}

#[derive(Clone, Debug, Default)]
pub struct Document {
    pub global: Vec<Directive>,
    pub sites: Vec<SiteBlock>,
    /// `import` paths or globs, resolved by `include.rs`.
    pub imports: Vec<Token>,
    /// Every file read, in order (the main file first), as read.
    pub sources: Vec<crate::model::Source>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

pub fn parse(tokens: Vec<Token>) -> Result<Document, ConfigError> {
    let mut parser = Parser { tokens, pos: 0 };
    let mut document = Document::default();
    parser.skip_newlines();
    if parser.peek_kind() == Some(&Kind::Open) {
        let open = parser.next().expect("peeked");
        parser.expect_newline(&open)?;
        document.global = parser.block_body(&open)?;
        parser.end_of_line()?;
    }
    loop {
        parser.skip_newlines();
        let Some(first) = parser.peek().cloned() else {
            break;
        };
        match first.kind {
            Kind::Word if first.text == "import" && !first.quoted => {
                document.imports.push(parser.import()?);
            }
            Kind::Word => document.sites.push(parser.site()?),
            Kind::Open => {
                return Err(ConfigError::at(
                    &first.pos,
                    "the global options block must come first",
                ));
            }
            _ => {
                return Err(ConfigError::at(
                    &first.pos,
                    format!("unexpected `{}`", first.text),
                ));
            }
        }
    }
    Ok(document)
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> Option<&Kind> {
        self.peek().map(|t| &t.kind)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        self.pos += usize::from(token.is_some());
        token
    }

    fn skip_newlines(&mut self) {
        while self.peek_kind() == Some(&Kind::Newline) {
            self.pos += 1;
        }
    }

    fn expect_newline(&mut self, after: &Token) -> Result<(), ConfigError> {
        match self.next() {
            Some(t) if t.kind == Kind::Newline => Ok(()),
            None => Err(ConfigError::at(
                &after.pos,
                "unexpected end of file after `{`",
            )),
            Some(t) => Err(ConfigError::at(
                &t.pos,
                "nothing may follow `{` on the same line",
            )),
        }
    }

    /// After a closing brace: a newline or the end of the file.
    fn end_of_line(&mut self) -> Result<(), ConfigError> {
        match self.peek() {
            None => Ok(()),
            Some(t) if t.kind == Kind::Newline => {
                self.pos += 1;
                Ok(())
            }
            Some(t) => Err(ConfigError::at(
                &t.pos,
                "nothing may follow `}` on the same line",
            )),
        }
    }

    /// `import PATH` on one line; returns the path token.
    fn import(&mut self) -> Result<Token, ConfigError> {
        let keyword = self.next().expect("caller checked");
        let path = match self.next() {
            Some(t) if t.kind == Kind::Word => t,
            _ => {
                return Err(
                    ConfigError::at(&keyword.pos, "`import` needs a file or glob")
                        .with_hint("like: import /etc/caph/sites/*.caph"),
                );
            }
        };
        match self.next() {
            None => Ok(path),
            Some(t) if t.kind == Kind::Newline => Ok(path),
            Some(t) => Err(ConfigError::at(&t.pos, "`import` takes exactly one path")),
        }
    }

    fn site(&mut self) -> Result<SiteBlock, ConfigError> {
        let mut addresses = Vec::new();
        let pos = self.peek().expect("caller checked").pos.clone();
        // `pos` names the site in "expected `{`" errors at end of file.
        loop {
            match self.next() {
                Some(t) if t.kind == Kind::Word => {
                    for part in t.text.split(',').filter(|p| !p.is_empty()) {
                        addresses.push(Token {
                            text: part.to_owned(),
                            ..t.clone()
                        });
                    }
                }
                Some(t) if t.kind == Kind::Open => {
                    if addresses.is_empty() {
                        return Err(ConfigError::at(
                            &t.pos,
                            "a site block needs at least one address",
                        ));
                    }
                    self.expect_newline(&t)?;
                    let directives = self.block_body(&t)?;
                    self.end_of_line()?;
                    return Ok(SiteBlock {
                        addresses,
                        directives,
                    });
                }
                Some(t) if t.kind == Kind::Newline => {
                    return Err(
                        ConfigError::at(&t.pos, "expected `{` after the site address")
                            .with_hint("put `{` on the same line as the address"),
                    );
                }
                Some(t) => return Err(ConfigError::at(&t.pos, format!("unexpected `{}`", t.text))),
                None => return Err(ConfigError::at(&pos, "expected `{` after the site address")),
            }
        }
    }

    /// Directives up to and including the matching `}`.
    fn block_body(&mut self, open: &Token) -> Result<Vec<Directive>, ConfigError> {
        let mut directives = Vec::new();
        loop {
            self.skip_newlines();
            match self.peek().cloned() {
                None => return Err(ConfigError::at(&open.pos, "this `{` is never closed")),
                Some(t) if t.kind == Kind::Close => {
                    self.pos += 1;
                    return Ok(directives);
                }
                Some(t) if t.kind == Kind::Open => {
                    return Err(ConfigError::at(
                        &t.pos,
                        "a block needs a directive name before `{`",
                    ));
                }
                Some(_) => directives.push(self.directive()?),
            }
        }
    }

    fn directive(&mut self) -> Result<Directive, ConfigError> {
        let name = self.next().expect("caller checked");
        let mut args = Vec::new();
        loop {
            match self.peek().cloned() {
                None => {
                    return Ok(Directive {
                        name,
                        args,
                        block: None,
                    });
                }
                Some(t) if t.kind == Kind::Newline => {
                    self.pos += 1;
                    return Ok(Directive {
                        name,
                        args,
                        block: None,
                    });
                }
                Some(t) if t.kind == Kind::Open => {
                    self.pos += 1;
                    self.expect_newline(&t)?;
                    let block = self.block_body(&t)?;
                    self.end_of_line()?;
                    return Ok(Directive {
                        name,
                        args,
                        block: Some(block),
                    });
                }
                // A `}` right after arguments closes the enclosing block; let
                // the caller consume it.
                Some(t) if t.kind == Kind::Close => {
                    return Ok(Directive {
                        name,
                        args,
                        block: None,
                    });
                }
                Some(t) => {
                    self.pos += 1;
                    args.push(t);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;

    fn doc(source: &str) -> Result<Document, ConfigError> {
        parse(tokenize("Caphfile", source, &|_| None)?)
    }

    #[test]
    fn parses_global_sites_and_nested_blocks() {
        let d = doc("{\n  admin /tmp/a.sock\n}\n\na.com, b.com {\n  proxy x:1 y:2 {\n    balance least_conn\n  }\n  respond /api/* 404\n}\nhttp://c.com d.com {\n}\n").unwrap();
        assert_eq!(d.global.len(), 1);
        assert_eq!(d.sites.len(), 2);
        let site = &d.sites[0];
        assert_eq!(
            site.addresses
                .iter()
                .map(|t| t.text.as_str())
                .collect::<Vec<_>>(),
            ["a.com", "b.com"]
        );
        assert_eq!(site.directives[0].name.text, "proxy");
        assert_eq!(site.directives[0].args.len(), 2);
        assert_eq!(
            site.directives[0].block.as_ref().unwrap()[0].name.text,
            "balance"
        );
        assert_eq!(site.directives[1].args[0].text, "/api/*");
        assert_eq!(d.sites[1].addresses.len(), 2);
    }

    #[test]
    fn reports_structure_errors_with_positions() {
        let e = doc("a.com\n{\n}\n").unwrap_err();
        assert_eq!(e.pos.line, 1);
        let e = doc("a.com {\n  proxy x:1\n").unwrap_err();
        assert!(e.message.contains("never closed"), "{e}");
        let e = doc("a.com { proxy x }\n").unwrap_err();
        assert!(e.message.contains("same line"), "{e}");
        let e = doc("a.com {\n}\n{\n}\n").unwrap_err();
        assert!(e.message.contains("global"), "{e}");
    }
}
