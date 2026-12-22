//! Command-line parsing on std only.

use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
caph: reverse proxy, load balancer and automatic-HTTPS server

USAGE:
  caph run    [--config PATH]            serve the Caphfile (default ./Caphfile or ./Gatefile, else /etc/caph/Caphfile or /etc/caph/Gatefile)
  caph check  [--config PATH] [--offline]
                                         validate a Caphfile and exit; with automatic certificates it
                                         also checks their DNS setup and prints the records to add
                                         (advisory, about 5 s of lookups; --offline skips them)
  caph reload [--config PATH]        tell a running caph to reload (via its admin socket)
  caph upgrade [--config PATH] [--binary PATH]
                                         replace the running process without rebinding its ports
  caph status [--config PATH]        print the running server's status: connections, certificates,
                                         log level, panics, and every failure signature seen with counts
  caph renew NAME [--config PATH]    renew NAME's automatic certificate now, replacing the current
                                         one (after a key leak or a CA notice); retries with backoff
  caph alert-test [--config PATH]    send a test message to the Caphfile's `alert` target and say
                                         whether it was accepted
  caph log-level LEVEL [--config PATH]
                                         change the running server's log level (error|warn|info|debug);
                                         debug also dumps every failure's connection trace
  caph reverseProxy --listen PORT|ADDR --to APP [--to APP...]
                                         send requests to an app without a Caphfile, e.g.
                                         caph reverseProxy --listen 8080 --to localhost:3000
                                         or --to unix:/run/app.sock
  caph import-caddy CADDYFILE        print the equivalent Caphfile (notes go to stderr)
  caph completion bash              print the built-in Bash completion script
  caph completion install           install it for your user and enable it in ~/.bashrc
  caph version
  caph help

ENVIRONMENT:
  CAPH_LOG=error|warn|info|debug     log level (default info)
  CAPH_COMPLETION=off              disable automatic Bash completion installation
";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run {
        config: Option<PathBuf>,
    },
    Check {
        config: Option<PathBuf>,
        /// Skip the DNS lookups.
        offline: bool,
    },
    Reload {
        config: Option<PathBuf>,
    },
    Upgrade {
        config: Option<PathBuf>,
        binary: Option<PathBuf>,
    },
    Status {
        config: Option<PathBuf>,
    },
    LogLevel {
        level: String,
        config: Option<PathBuf>,
    },
    Renew {
        name: String,
        config: Option<PathBuf>,
    },
    AlertTest {
        config: Option<PathBuf>,
    },
    Proxy {
        from: String,
        to: Vec<String>,
    },
    ImportCaddy {
        caddyfile: PathBuf,
    },
    Completion(Completion),
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Completion {
    Bash,
    Install,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Ok(Command::Help);
    };
    let rest: Vec<String> = args.collect();
    match command.as_str() {
        "run" => Ok(Command::Run {
            config: config_flag(&rest)?,
        }),
        "check" => {
            let offline = rest.iter().any(|flag| flag == "--offline");
            let flags: Vec<String> = rest.into_iter().filter(|f| f != "--offline").collect();
            Ok(Command::Check {
                config: config_flag(&flags)?,
                offline,
            })
        }
        "reload" => Ok(Command::Reload {
            config: config_flag(&rest)?,
        }),
        "upgrade" => {
            let mut config = None;
            let mut binary = None;
            let mut iter = rest.iter();
            while let Some(flag) = iter.next() {
                let path = iter.next().ok_or_else(|| format!("{flag} needs a path"))?;
                match flag.as_str() {
                    "--config" | "-c" if config.is_none() => config = Some(PathBuf::from(path)),
                    "--binary" if binary.is_none() => binary = Some(PathBuf::from(path)),
                    _ => return Err(format!("unknown or repeated option {flag}")),
                }
            }
            Ok(Command::Upgrade { config, binary })
        }
        "status" => Ok(Command::Status {
            config: config_flag(&rest)?,
        }),
        "alert-test" => Ok(Command::AlertTest {
            config: config_flag(&rest)?,
        }),
        "log-level" => match rest.split_first() {
            Some((level, flags)) if caph_obs::log::Level::parse(level).is_some() => {
                Ok(Command::LogLevel {
                    level: level.clone(),
                    config: config_flag(flags)?,
                })
            }
            _ => Err("log-level takes error, warn, info or debug".into()),
        },
        "renew" => match rest.split_first() {
            // The name travels in the admin request line: host-name
            // characters only.
            Some((name, flags))
                if !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-.*".contains(&b)) =>
            {
                Ok(Command::Renew {
                    name: name.to_ascii_lowercase(),
                    config: config_flag(flags)?,
                })
            }
            _ => Err("renew takes one host name".into()),
        },
        "reverseProxy" | "reverse-proxy" | "proxy" => {
            let mut from = None;
            let mut to = Vec::new();
            let mut iter = rest.iter();
            while let Some(flag) = iter.next() {
                let value = iter.next().ok_or_else(|| format!("{flag} needs a value"))?;
                match flag.as_str() {
                    "--listen" | "--from" => {
                        if from.is_some() {
                            return Err("choose one listening address with --listen".into());
                        }
                        from = Some(
                            if flag == "--listen"
                                && !value.is_empty()
                                && value.bytes().all(|b| b.is_ascii_digit())
                            {
                                let port = value
                                    .parse::<u16>()
                                    .ok()
                                    .filter(|p| *p > 0)
                                    .ok_or("the listening port must be from 1 to 65535")?;
                                format!(":{port}")
                            } else {
                                value.clone()
                            },
                        );
                    }
                    "--to" => to.push(value.clone()),
                    _ => return Err(format!("unknown option {flag}")),
                }
            }
            let from = from.ok_or("reverseProxy needs --listen, for example --listen 8080")?;
            if to.is_empty() {
                return Err(
                    "reverseProxy needs an app address, for example --to localhost:3000".into(),
                );
            }
            Ok(Command::Proxy { from, to })
        }
        "import-caddy" => match rest.as_slice() {
            [path] => Ok(Command::ImportCaddy {
                caddyfile: PathBuf::from(path),
            }),
            _ => Err("import-caddy takes one Caddyfile path".into()),
        },
        "completion" => match rest.as_slice() {
            [action] if action == "bash" => Ok(Command::Completion(Completion::Bash)),
            [action] if action == "install" => Ok(Command::Completion(Completion::Install)),
            _ => Err("completion takes bash or install".into()),
        },
        "version" | "--version" | "-V" => Ok(Command::Version),
        "help" | "--help" | "-h" => Ok(Command::Help),
        other => Err(format!("unknown command `{other}`")),
    }
}

fn config_flag(rest: &[String]) -> Result<Option<PathBuf>, String> {
    match rest {
        [] => Ok(None),
        [flag, path] if flag == "--config" || flag == "-c" => Ok(Some(PathBuf::from(path))),
        [flag, ..] => Err(format!("unknown option {flag}")),
    }
}

/// `--config`, else `./Caphfile` (or legacy `./Gatefile`) when present, else
/// `/etc/caph/Caphfile` (or `/etc/caph/Gatefile` when present).
pub fn config_path(explicit: Option<PathBuf>) -> PathBuf {
    config_path_in(explicit, Path::new("."), Path::new("/etc/caph"))
}

fn config_path_in(explicit: Option<PathBuf>, local_dir: &Path, system_dir: &Path) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    for name in ["Caphfile", "Gatefile"] {
        let candidate = if local_dir == Path::new(".") {
            PathBuf::from(name)
        } else {
            local_dir.join(name)
        };
        if candidate.exists() {
            return candidate;
        }
    }
    let system_caph = system_dir.join("Caphfile");
    if system_caph.exists() {
        return system_caph;
    }
    let system_gate = system_dir.join("Gatefile");
    if system_gate.exists() {
        return system_gate;
    }
    system_caph
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_actions_are_exact_and_reject_extra_arguments() {
        assert_eq!(
            parse_str("completion bash").unwrap(),
            Command::Completion(Completion::Bash)
        );
        assert_eq!(
            parse_str("completion install").unwrap(),
            Command::Completion(Completion::Install)
        );
        assert!(parse_str("completion fish").is_err());
        assert!(parse_str("completion install --config Caphfile").is_err());
    }

    fn parse_str(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn reverse_proxy_uses_a_plain_port_and_keeps_the_original_command_working() {
        let expected = Command::Proxy {
            from: ":8080".into(),
            to: vec!["localhost:3000".into()],
        };
        for input in [
            "reverseProxy --listen 8080 --to localhost:3000",
            "reverse-proxy --listen :8080 --to localhost:3000",
            "proxy --from :8080 --to localhost:3000",
        ] {
            assert_eq!(parse_str(input).unwrap(), expected);
        }
        assert!(parse_str("reverseProxy --listen 0 --to localhost:3000").is_err());
        assert!(parse_str("reverseProxy --listen 65536 --to localhost:3000").is_err());
        assert!(parse_str("reverseProxy --listen 8080 --listen 9000 --to localhost:3000").is_err());
        assert!(parse_str("reverseProxy --listen 8080 --from :9000 --to localhost:3000").is_err());
        assert_eq!(
            parse_str("reverseProxy --listen 8080 --to unix:/run/app.sock").unwrap(),
            Command::Proxy {
                from: ":8080".into(),
                to: vec!["unix:/run/app.sock".into()],
            }
        );
        assert_eq!(
            parse(
                [
                    "reverseProxy",
                    "--listen",
                    "8080",
                    "--to",
                    "unix:/run/my app.sock",
                    "--to",
                    "h2c+unix:/run/grpc.sock",
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap(),
            Command::Proxy {
                from: ":8080".into(),
                to: vec![
                    "unix:/run/my app.sock".into(),
                    "h2c+unix:/run/grpc.sock".into(),
                ],
            }
        );
    }

    #[test]
    fn parses_commands() {
        assert_eq!(parse_str("run").unwrap(), Command::Run { config: None });
        assert_eq!(
            parse_str("upgrade --binary /new --config /Caphfile").unwrap(),
            Command::Upgrade {
                config: Some("/Caphfile".into()),
                binary: Some("/new".into())
            }
        );
        assert!(parse_str("upgrade --binary").is_err());
        assert!(parse_str("upgrade --binary /a --binary /b").is_err());
        assert_eq!(
            parse_str("check --config /x").unwrap(),
            Command::Check {
                config: Some("/x".into()),
                offline: false
            }
        );
        assert_eq!(
            parse_str("check --offline -c /x").unwrap(),
            Command::Check {
                config: Some("/x".into()),
                offline: true
            }
        );
        assert!(parse_str("check --offline --offline").is_ok());
        assert_eq!(
            parse_str("proxy --from :8080 --to a:1 --to b:2").unwrap(),
            Command::Proxy {
                from: ":8080".into(),
                to: vec!["a:1".into(), "b:2".into()]
            }
        );
        assert_eq!(
            parse_str("renew A.example.com -c /x").unwrap(),
            Command::Renew {
                name: "a.example.com".into(),
                config: Some("/x".into())
            }
        );
        assert!(parse_str("renew").is_err());
        assert_eq!(
            parse_str("alert-test -c /x").unwrap(),
            Command::AlertTest {
                config: Some("/x".into())
            }
        );
        assert!(parse_str("renew a/b").is_err(), "no path characters");
        assert_eq!(parse_str("").unwrap(), Command::Help);
        assert!(parse_str("proxy --to a:1").is_err());
        assert!(parse_str("run --verbose").is_err());
        assert!(parse_str("launch").is_err());
    }

    #[test]
    fn config_path_prefers_caphfile_and_falls_back_to_gatefile() {
        let root = std::env::temp_dir().join(format!(
            "caph-cli-config-path-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let local = root.join("local");
        let system = root.join("etc");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&system).unwrap();

        // Explicit flag always wins.
        assert_eq!(
            config_path_in(Some(PathBuf::from("/custom/path")), &local, &system),
            PathBuf::from("/custom/path")
        );
        // When nothing exists, defaults to system Caphfile.
        assert_eq!(
            config_path_in(None, &local, &system),
            system.join("Caphfile")
        );
        // System Gatefile fallback.
        std::fs::write(system.join("Gatefile"), "").unwrap();
        assert_eq!(
            config_path_in(None, &local, &system),
            system.join("Gatefile")
        );
        // System Caphfile wins over system Gatefile.
        std::fs::write(system.join("Caphfile"), "").unwrap();
        assert_eq!(
            config_path_in(None, &local, &system),
            system.join("Caphfile")
        );
        // Local Gatefile fallback wins over system Caphfile.
        std::fs::write(local.join("Gatefile"), "").unwrap();
        assert_eq!(
            config_path_in(None, &local, &system),
            local.join("Gatefile")
        );
        // Local Caphfile wins over local Gatefile.
        std::fs::write(local.join("Caphfile"), "").unwrap();
        assert_eq!(
            config_path_in(None, &local, &system),
            local.join("Caphfile")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
