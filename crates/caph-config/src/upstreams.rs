//! App addresses in reverseProxy: commas or whitespace separate addresses.
//! Empty items, a final comma and invalid addresses are errors. Quoted
//! values stay one address, never a list. Tokens retain their source position
//! so an error still points to the exact address or comma that caused it.

use crate::{ConfigError, Pos, lexer::Token, model::UpstreamAddr, values};

pub(crate) fn parse(tokens: &[Token]) -> Result<Vec<UpstreamAddr>, ConfigError> {
    let mut addresses = Vec::new();
    let mut pending_comma: Option<Pos> = None;
    for token in tokens {
        if token.quoted || token.text.is_empty() {
            addresses.push(values::upstream(token)?);
            pending_comma = None;
            continue;
        }
        let mut offset = 0;
        for part in token.text.split_inclusive(',') {
            let comma = part.ends_with(',');
            let value = part.strip_suffix(',').unwrap_or(part);
            if !value.is_empty() {
                let mut address = token.clone();
                address.text = value.to_owned();
                address.pos.col += offset;
                addresses.push(values::upstream(&address)?);
                pending_comma = None;
            }
            if comma {
                let mut pos = token.pos.clone();
                pos.col += offset + value.len();
                if pending_comma.is_some() || addresses.is_empty() {
                    return Err(ConfigError::at(
                        &pos,
                        "an app address is missing beside this comma",
                    )
                    .with_hint("like: reverseProxy localhost:9000, localhost:9001"));
                }
                pending_comma = Some(pos);
            }
            offset += part.len();
        }
    }
    if let Some(pos) = pending_comma {
        return Err(
            ConfigError::at(&pos, "an app address is missing after this comma")
                .with_hint("add another app address, or remove the last comma"),
        );
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use crate::{Handler, load_str};

    fn config(addresses: &str) -> Result<crate::Config, crate::ConfigError> {
        load_str(
            "Caphfile",
            &format!("http://example.test {{\n    reverseProxy {addresses}\n}}\n"),
            &|_| None,
        )
    }

    #[test]
    fn comma_lists_compile_the_same_as_space_lists_including_ipv6_and_tls() {
        let forms = [
            "localhost:9000 localhost:9001 [::1]:9002 https://api.test:9443",
            "localhost:9000, localhost:9001, [::1]:9002, https://api.test:9443",
            "localhost:9000,localhost:9001,[::1]:9002,https://api.test:9443",
            "localhost:9000 , localhost:9001 , [::1]:9002 , https://api.test:9443",
        ];
        let mut expected = None;
        for form in forms {
            let c = config(form).unwrap();
            let Handler::Proxy(spec) = &c.sites[0].routes[0].handler else {
                panic!("not a proxy");
            };
            if let Some(expected) = &expected {
                assert_eq!(&spec.upstreams, expected, "{form}");
            } else {
                expected = Some(spec.upstreams.clone());
            }
        }
    }

    #[test]
    fn empty_list_items_and_final_commas_are_rejected_at_the_comma() {
        for form in [
            ",localhost:9000",
            "localhost:9000,",
            "localhost:9000,,localhost:9001",
            "localhost:9000, , localhost:9001",
        ] {
            let error = config(form).unwrap_err();
            assert!(
                error.message.contains("app address is missing"),
                "{form}: {error}"
            );
            assert_eq!(error.pos.line, 2);
            let index = error.pos.col - 1;
            let line = format!("    reverseProxy {form}");
            assert_eq!(line.as_bytes()[index], b',');
        }
    }

    #[test]
    fn quoted_lists_and_empty_environment_values_are_not_silently_split_or_skipped() {
        assert!(config("\"localhost:9000,localhost:9001\"").is_err());
        assert!(config("localhost:9000 {$EMPTY:}").is_err());
        assert!(config("localhost:9000, \"\"").is_err());
    }

    #[test]
    fn comma_lists_handle_unix_mixed_tcp_and_quoted_spaces() {
        let c = config("unix:/run/a.sock, unix:///run/b.sock, 127.0.0.1:8080").unwrap();
        let Handler::Proxy(spec) = &c.sites[0].routes[0].handler else {
            panic!("not a proxy");
        };
        assert_eq!(
            spec.upstreams,
            [
                crate::UpstreamAddr::unix("/run/a.sock"),
                crate::UpstreamAddr::unix("/run/b.sock"),
                crate::UpstreamAddr::tcp("127.0.0.1", 8080),
            ]
        );

        let spaced = config("\"unix:/run/my app.sock\", unix:/run/b.sock").unwrap();
        let Handler::Proxy(spec) = &spaced.sites[0].routes[0].handler else {
            panic!("not a proxy");
        };
        assert_eq!(
            spec.upstreams,
            [
                crate::UpstreamAddr::unix("/run/my app.sock"),
                crate::UpstreamAddr::unix("/run/b.sock"),
            ]
        );

        // Error position points at the invalid Unix upstream after a comma.
        let err = config("unix:/run/a.sock, unix:relative.sock").unwrap_err();
        assert_eq!(err.pos.line, 2);
        assert_eq!(err.pos.col, "    reverseProxy unix:/run/a.sock, ".len() + 1);
    }
}
