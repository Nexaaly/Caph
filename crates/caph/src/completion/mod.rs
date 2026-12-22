//! Embedded Bash completion and first-use setup for interactive CLI commands.
//! Installation is confined to the invoking user's files; serving and machine
//! output do not run setup. The script works without a bash-completion package.

mod install;
pub use install::install;

use crate::cli::Command;
use std::{io::IsTerminal, path::Path};

pub const SCRIPT: &str = include_str!("bash.bash");

pub fn automatic(command: &Command) {
    let shell = std::env::var_os("SHELL");
    let disabled = std::env::var_os("CAPH_COMPLETION").is_some_and(|v| v == "off");
    if !eligible(
        command,
        shell.as_deref().map(Path::new),
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        caph_sys::effective_user_id(),
        disabled,
    ) {
        return;
    }
    if let Ok(installed) = install()
        && installed.changed
    {
        crate::commands::stderr_line(format_args!(
            "Caph: Bash completion installed; open a new terminal to use Tab."
        ));
    }
}

fn eligible(
    command: &Command,
    shell: Option<&Path>,
    terminal: bool,
    uid: u32,
    disabled: bool,
) -> bool {
    terminal
        && uid != 0
        && !disabled
        && shell
            .and_then(Path::file_name)
            .is_some_and(|name| name == "bash")
        && matches!(
            command,
            Command::Check { .. }
                | Command::Reload { .. }
                | Command::Upgrade { .. }
                | Command::Status { .. }
                | Command::LogLevel { .. }
                | Command::Renew { .. }
                | Command::AlertTest { .. }
        )
}

#[cfg(test)]
mod tests;
