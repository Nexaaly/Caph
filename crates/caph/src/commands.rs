//! One-shot CLI operations: checking config, admin requests and shell setup.
//! Server startup stays in main; machine output keeps its existing format.

use crate::{
    admin,
    cli::{self, Command, Completion},
    completion, dnscheck, handover,
};
use std::{path::PathBuf, process::ExitCode};

pub fn run(command: Command) -> ExitCode {
    match command {
        Command::Help => {
            print!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Command::ImportCaddy { caddyfile } => {
            let source = match std::fs::read_to_string(&caddyfile) {
                Ok(source) => source,
                Err(e) => {
                    eprintln!("cannot read {}: {e}", caddyfile.display());
                    return ExitCode::from(2);
                }
            };
            match caph_config::caddy::translate(&caddyfile.display().to_string(), &source) {
                Ok(translation) => {
                    for note in &translation.notes {
                        eprintln!("note: {note}");
                    }
                    print!("{}", translation.caphfile);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        Command::Version => {
            println!("caph {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Check { config, offline } => {
            let path = cli::config_path(config);
            match caph_config::load_file(&path) {
                Ok(config) => {
                    // Certificate files are read and checked as a start would.
                    let certificate_warnings = match caph_proxy::runtime::load_certificates(&config)
                    {
                        Ok((_, warnings)) => warnings,
                        Err(e) => {
                            eprintln!("{}: {e}", path.display());
                            return ExitCode::from(2);
                        }
                    };
                    // HTTPS upstreams' CA files, read as a start would.
                    if let Err(e) = caph_proxy::runtime::load_upstream_tls(&config) {
                        eprintln!("{}: {e}", path.display());
                        return ExitCode::from(2);
                    }
                    println!(
                        "{}: valid ({} sites, {} listeners)",
                        path.display(),
                        config.sites.len(),
                        config.listeners.len()
                    );
                    for warning in &config.warnings {
                        println!("warning: {warning}");
                    }
                    for warning in &certificate_warnings {
                        println!("warning: {warning}");
                    }
                    let managed: Vec<&str> = config
                        .sites
                        .iter()
                        .filter(|site| site.tls == Some(caph_config::SiteTls::Managed))
                        .flat_map(|site| site.tls_names.iter().map(String::as_str))
                        .collect();
                    if !managed.is_empty() {
                        println!(
                            "automatic certificates from {}: {}",
                            config.global.acme.directory,
                            managed.join(", ")
                        );
                    }
                    match &config.global.alert {
                        Some(alert) => {
                            println!("alerts: {} to {}", alert.format.name(), alert.redacted())
                        }
                        None => println!(
                            "alerts: none; failures that need you are only logged (add `alert <url>`)"
                        ),
                    }
                    if !offline {
                        for line in dnscheck::report(&config) {
                            println!("{line}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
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
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            match admin::request_reload(&socket) {
                Ok(body) => {
                    println!("reloaded: {body}");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("reload failed: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Upgrade { config, binary } => {
            let path = cli::config_path(config);
            let socket = match caph_config::load_file(&path) {
                Ok(config) => config.global.admin,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let target = match binary {
                Some(path) if path.is_absolute() => Some(path),
                Some(path) => match std::env::current_dir() {
                    Ok(cwd) => Some(cwd.join(path)),
                    Err(e) => {
                        eprintln!("upgrade failed: cannot resolve binary path: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let target = target.as_deref().map(handover::encode_path);
            let request =
                target.map_or_else(|| "/upgrade".to_owned(), |path| format!("/upgrade/{path}"));
            match admin::request(&socket, "POST", &request) {
                Ok(body) => {
                    println!("upgraded: {body}");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("upgrade failed: {message}");
                    ExitCode::FAILURE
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
            print!("{}", completion::SCRIPT);
            ExitCode::SUCCESS
        }
        Command::Completion(Completion::Install) => match completion::install() {
            Ok(installed) => {
                println!(
                    "Bash completion installed at {}",
                    installed.script.display()
                );
                println!("Open a new Bash terminal to use Tab.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("caph: cannot install Bash completion: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Run { .. } | Command::Proxy { .. } => {
            eprintln!("caph: internal CLI dispatch error");
            ExitCode::FAILURE
        }
    }
}

/// Sends one request to the admin socket named in the Caphfile and prints
/// the JSON answer.
fn admin_command(config: Option<PathBuf>, method: &str, path: String) -> ExitCode {
    let path_to_config = cli::config_path(config);
    let socket = match caph_config::load_file(&path_to_config) {
        Ok(config) => config.global.admin,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match admin::request(&socket, method, &path) {
        Ok(body) => {
            println!("{body}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("caph: {message}");
            ExitCode::FAILURE
        }
    }
}
