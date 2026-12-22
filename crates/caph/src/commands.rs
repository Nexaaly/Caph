//! One-shot CLI operations: checking config, admin requests and shell setup.
//! Server startup stays in main; machine output keeps its existing format.
//!
//! Stdout writes go through `write_stdout` / `stdout_line` so a closed
//! downstream pipe (e.g. `caph check | head`) exits cleanly with status 0
//! instead of panicking, while the process keeps `SIGPIPE` ignored for the
//! server paths.

use crate::{
    admin,
    cli::{self, Command, Completion},
    completion, dnscheck, handover,
};
use std::{
    fmt,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

pub fn run(command: Command, modules: &caph_proxy::ModuleRegistry) -> ExitCode {
    match execute(command, modules) {
        Ok(code) => code,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            stderr_line(format_args!("caph: write error: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn execute(command: Command, modules: &caph_proxy::ModuleRegistry) -> io::Result<ExitCode> {
    match command {
        Command::Help => {
            write_stdout(format_args!("{}", cli::USAGE))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ImportCaddy { caddyfile } => {
            let source = match std::fs::read_to_string(&caddyfile) {
                Ok(source) => source,
                Err(e) => {
                    stderr_line(format_args!("cannot read {}: {e}", caddyfile.display()));
                    return Ok(ExitCode::from(2));
                }
            };
            match caph_config::caddy::translate(&caddyfile.display().to_string(), &source) {
                Ok(translation) => {
                    for note in &translation.notes {
                        if !stderr_line(format_args!("note: {note}")) {
                            break;
                        }
                    }
                    write_stdout(format_args!("{}", translation.caphfile))?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    stderr_line(format_args!("{e}"));
                    Ok(ExitCode::from(2))
                }
            }
        }
        Command::Version => {
            stdout_line(format_args!("caph {}", env!("CARGO_PKG_VERSION")))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Check { config, offline } => {
            let path = cli::config_path(config);
            match caph_config::load_file(&path) {
                Ok(config) => {
                    // Module routes must resolve against registered modules as a start would.
                    if let Err(e) = caph_proxy::runtime::validate_modules(&config, modules) {
                        stderr_line(format_args!("{}: {e}", path.display()));
                        return Ok(ExitCode::from(2));
                    }
                    // Certificate files are read and checked as a start would.
                    let certificate_warnings = match caph_proxy::runtime::load_certificates(&config)
                    {
                        Ok((_, warnings)) => warnings,
                        Err(e) => {
                            stderr_line(format_args!("{}: {e}", path.display()));
                            return Ok(ExitCode::from(2));
                        }
                    };
                    // HTTPS upstreams' CA files, read as a start would.
                    if let Err(e) = caph_proxy::runtime::load_upstream_tls(&config) {
                        stderr_line(format_args!("{}: {e}", path.display()));
                        return Ok(ExitCode::from(2));
                    }
                    stdout_line(format_args!(
                        "{}: valid ({} sites, {} listeners)",
                        path.display(),
                        config.sites.len(),
                        config.listeners.len()
                    ))?;
                    for warning in &config.warnings {
                        stdout_line(format_args!("warning: {warning}"))?;
                    }
                    for warning in &certificate_warnings {
                        stdout_line(format_args!("warning: {warning}"))?;
                    }
                    let managed: Vec<&str> = config
                        .sites
                        .iter()
                        .filter(|site| site.tls == Some(caph_config::SiteTls::Managed))
                        .flat_map(|site| site.tls_names.iter().map(String::as_str))
                        .collect();
                    if !managed.is_empty() {
                        stdout_line(format_args!(
                            "automatic certificates from {}: {}",
                            config.global.acme.directory,
                            managed.join(", ")
                        ))?;
                    }
                    match &config.global.alert {
                        Some(alert) => stdout_line(format_args!(
                            "alerts: {} to {}",
                            alert.format.name(),
                            alert.redacted()
                        ))?,
                        None => stdout_line(format_args!(
                            "alerts: none; failures that need you are only logged (add `alert <url>`)"
                        ))?,
                    }
                    if !offline {
                        for line in dnscheck::report(&config) {
                            stdout_line(format_args!("{line}"))?;
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    stderr_line(format_args!("{e}"));
                    Ok(ExitCode::from(2))
                }
            }
        }
        Command::Reload { config } => {
            // Validate first: a broken Caphfile is reported here, where the
            // operator is looking, and the running server is never bothered.
            let path = cli::config_path(config);
            let socket = match caph_config::load_file(&path) {
                Ok(config) => config.global.admin,
                Err(e) => {
                    stderr_line(format_args!("{e}"));
                    return Ok(ExitCode::from(2));
                }
            };
            match admin::request_reload(&socket) {
                Ok(body) => {
                    stdout_line(format_args!("reloaded: {body}"))?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(message) => {
                    stderr_line(format_args!("reload failed: {message}"));
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::Upgrade { config, binary } => {
            let path = cli::config_path(config);
            let socket = match caph_config::load_file(&path) {
                Ok(config) => config.global.admin,
                Err(e) => {
                    stderr_line(format_args!("{e}"));
                    return Ok(ExitCode::from(2));
                }
            };
            let target = match binary {
                Some(path) if path.is_absolute() => Some(path),
                Some(path) => match std::env::current_dir() {
                    Ok(cwd) => Some(cwd.join(path)),
                    Err(e) => {
                        stderr_line(format_args!(
                            "upgrade failed: cannot resolve binary path: {e}"
                        ));
                        return Ok(ExitCode::FAILURE);
                    }
                },
                None => None,
            };
            let target = target.as_deref().map(handover::encode_path);
            let request =
                target.map_or_else(|| "/upgrade".to_owned(), |path| format!("/upgrade/{path}"));
            match admin::request(&socket, "POST", &request) {
                Ok(body) => {
                    stdout_line(format_args!("upgraded: {body}"))?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(message) => {
                    stderr_line(format_args!("upgrade failed: {message}"));
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::Status { config } => admin_command(config, "GET", "/status".into()),
        Command::LogLevel { level, config } => {
            admin_command(config, "POST", format!("/log-level/{level}"))
        }
        Command::Renew { name, config } => admin_command(config, "POST", format!("/renew/{name}")),
        Command::AlertTest { config } => admin_command(config, "POST", "/alert/test".into()),
        Command::Completion(Completion::Bash) => {
            write_stdout(format_args!("{}", completion::SCRIPT))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Completion(Completion::Install) => match completion::install() {
            Ok(installed) => {
                stdout_line(format_args!(
                    "Bash completion installed at {}",
                    installed.script.display()
                ))?;
                stdout_line(format_args!("Open a new Bash terminal to use Tab."))?;
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => {
                stderr_line(format_args!(
                    "caph: cannot install Bash completion: {error}"
                ));
                Ok(ExitCode::FAILURE)
            }
        },
        Command::Run { .. } | Command::Proxy { .. } => {
            stderr_line(format_args!("caph: internal CLI dispatch error"));
            Ok(ExitCode::FAILURE)
        }
    }
}

/// Sends one request to the admin socket named in the Caphfile and prints
/// the JSON answer.
fn admin_command(config: Option<PathBuf>, method: &str, path: String) -> io::Result<ExitCode> {
    let path_to_config = cli::config_path(config);
    let socket = match caph_config::load_file(&path_to_config) {
        Ok(config) => config.global.admin,
        Err(e) => {
            stderr_line(format_args!("{e}"));
            return Ok(ExitCode::from(2));
        }
    };
    match admin::request(&socket, method, &path) {
        Ok(body) => {
            stdout_line(format_args!("{body}"))?;
            Ok(ExitCode::SUCCESS)
        }
        Err(message) => {
            stderr_line(format_args!("caph: {message}"));
            Ok(ExitCode::FAILURE)
        }
    }
}

fn write_stdout(args: fmt::Arguments<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_fmt(args)?;
    out.flush()
}

fn stdout_line(args: fmt::Arguments<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{args}")?;
    out.flush()
}

/// Writes one line to stderr without panicking if stderr is a closed pipe.
pub(crate) fn stderr_line(args: fmt::Arguments<'_>) -> bool {
    let mut err = io::stderr().lock();
    writeln!(err, "{args}").is_ok() && err.flush().is_ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use caph_proxy::{Module, ModuleRegistry, ModuleRequest, ModuleResponse};

    use super::*;

    struct DummyMod;
    impl Module for DummyMod {
        fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            resp.set_body(b"ok");
        }
    }

    #[test]
    fn check_command_rejects_unknown_module_and_accepts_registered_module() {
        let dir = std::env::temp_dir().join(format!("caph-check-mod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Caphfile");
        std::fs::write(
            &path,
            "http://check.test:8080 {\n  module /api/* custom_mod\n}\n",
        )
        .unwrap();

        let empty = ModuleRegistry::new();
        let fail_code = run(
            Command::Check {
                config: Some(path.clone()),
                offline: true,
            },
            &empty,
        );
        assert_eq!(
            fail_code,
            ExitCode::from(2),
            "caph check must reject unregistered module names"
        );

        let mut registered = ModuleRegistry::new();
        registered.register("custom_mod", Arc::new(DummyMod));
        let ok_code = run(
            Command::Check {
                config: Some(path),
                offline: true,
            },
            &registered,
        );
        assert_eq!(
            ok_code,
            ExitCode::SUCCESS,
            "caph check must accept registered module names"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
