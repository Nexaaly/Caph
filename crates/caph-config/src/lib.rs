//! The Caphfile: Caph's Caddy-style configuration language.
//!
//! Pipeline: [`lexer`] (tokens with positions, `{$ENV}` substitution) →
//! [`parse`] (site blocks and directives) → [`include`] (resolving `import`)
//! → [`compile`] and [`directives`] (validation into the immutable
//! [`model::Config`]).
//!
//! Every error carries a file, line and column, and a hint where one helps
//! ("did you mean `reverseProxy`?"). Nothing here does network I/O; `load_file`
//! reads the config file and the files it imports.

mod acme;
mod cache;
pub mod caddy;
mod compile;
mod directives;
mod global;
mod include;
mod lexer;
pub mod matcher;
pub mod model;
mod names;
mod parse;
mod proxy;
mod ratelimit;
mod suggest;
mod upstreams;
mod values;

use std::{fmt, path::Path};

pub use matcher::{PathMatcher, RequestVars, Template};
pub use model::*;

/// A position in a Caphfile, for error messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pos {
    pub file: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub pos: Pos,
    pub message: String,
    pub hint: Option<String>,
}

impl ConfigError {
    pub fn at(pos: &Pos, message: impl Into<String>) -> ConfigError {
        ConfigError {
            pos: pos.clone(),
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> ConfigError {
        self.hint = Some(hint.into());
        self
    }

    /// The message and hint on one line, for logs.
    pub fn one_line(&self) -> String {
        let mut line = format!(
            "{}:{}:{}: {}",
            self.pos.file, self.pos.line, self.pos.col, self.message
        );
        if let Some(hint) = &self.hint {
            line.push_str(&format!(" (hint: {hint})"));
        }
        line
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}: {}",
            self.pos.file, self.pos.line, self.pos.col, self.message
        )?;
        if let Some(hint) = &self.hint {
            write!(f, "\n  hint: {hint}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// Reads and compiles a Caphfile, taking `{$VARS}` from the process environment.
pub fn load_file(path: &Path) -> Result<Config, ConfigError> {
    let name = path.display().to_string();
    let source = std::fs::read_to_string(path).map_err(|e| {
        ConfigError::at(
            &Pos {
                file: name.clone(),
                line: 0,
                col: 0,
            },
            format!("cannot read config: {e}"),
        )
    })?;
    let env = |var: &str| std::env::var(var).ok();
    compile::compile(include::load(&name, &source, path.parent(), &env)?)
}

/// Compiles Caphfile source; `env` resolves `{$VARS}`. Imports in source
/// given this way must use absolute paths.
pub fn load_str(
    file: &str,
    source: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Config, ConfigError> {
    compile::compile(include::load(file, source, None, env)?)
}
