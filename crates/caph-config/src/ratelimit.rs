//! `rateLimit [paths...] <count>/<period> [{ burst <count> }]`: per-visitor
//! HTTP request rate limiting using exact integer nanosecond GCRA bounds.
//!
//! Validation fails closed on zero, negative, non-ASCII-digit, sub-millisecond,
//! excessive, or overflowing rates and bursts so runtime arithmetic cannot
//! divide by zero, drift with floats, or overflow `u64` nanosecond clocks.

use std::time::Duration;

use crate::{
    ConfigError,
    compile::one_arg,
    directives::{matcher, split_paths},
    lexer::Token,
    model::{RateLimitRule, RateLimitSpec},
    names,
    parse::Directive,
    values,
};

pub(crate) fn rate_limit(d: &Directive) -> Result<RateLimitRule, ConfigError> {
    let (paths, rest) = split_paths(&d.args);
    let rate = match rest {
        [rate] => rate,
        [] => {
            return Err(
                ConfigError::at(&d.name.pos, "`rateLimit` needs a request rate")
                    .with_hint("like: rateLimit 100/m, or rateLimit /api/* 60/m"),
            );
        }
        [_, extra, ..] => {
            return Err(ConfigError::at(
                &extra.pos,
                "`rateLimit` takes one rate after any path patterns",
            )
            .with_hint("like: rateLimit /api/* /login 60/m"));
        }
    };
    let (count, period) = parse_rate(rate)?;
    let mut burst: Option<(u32, &Token)> = None;
    for option in d.block.as_deref().unwrap_or_default() {
        match names::RATE_LIMIT.resolve(&option.name.text) {
            "burst" => {
                if burst.is_some() {
                    return Err(ConfigError::at(
                        &option.name.pos,
                        "`burst` is set twice in this `rateLimit`",
                    ));
                }
                if option.block.is_some() {
                    return Err(ConfigError::at(
                        &option.name.pos,
                        "`burst` does not take a block",
                    ));
                }
                let arg = one_arg(option)?;
                let value = parse_positive_count(arg, "burst", RateLimitSpec::MAX_BURST)?;
                burst = Some((value, arg));
            }
            _ => return Err(names::RATE_LIMIT.unknown(&option.name, "rate limit option")),
        }
    }
    let (burst_value, burst_pos) = match burst {
        Some((value, arg)) => (value, &arg.pos),
        None => (count, &rate.pos),
    };
    let period_ns = period.as_nanos();
    if u128::from(count) > period_ns {
        return Err(ConfigError::at(
            &rate.pos,
            format!("rate `{}` exceeds 1 request per nanosecond", rate.text),
        )
        .with_hint("lower the count or use a longer period"));
    }
    let tau_ns = period_ns.div_ceil(u128::from(count));
    let burst_window_ns = u128::from(burst_value)
        .checked_mul(tau_ns)
        .filter(|&window| window <= u128::from(RateLimitSpec::MAX_BURST_WINDOW_NS))
        .and_then(|window| u64::try_from(window).ok())
        .ok_or_else(|| {
            ConfigError::at(
                burst_pos,
                "burst window exceeds the 365 day maximum for `rateLimit`",
            )
            .with_hint("lower `burst` or use a shorter rate limit period")
        })?;
    let emission_interval_ns = u64::try_from(tau_ns).map_err(|_| {
        ConfigError::at(&rate.pos, "rate limit emission interval overflows")
            .with_hint("use a shorter period or a higher count")
    })?;
    Ok(RateLimitRule {
        paths: matcher(paths)?,
        spec: RateLimitSpec {
            count,
            period,
            burst: burst_value,
            emission_interval_ns,
            burst_window_ns,
        },
        pos: d.name.pos.clone(),
    })
}

fn parse_rate(token: &Token) -> Result<(u32, Duration), ConfigError> {
    let Some((count_str, period_str)) = token.text.split_once('/') else {
        return Err(
            ConfigError::at(&token.pos, format!("invalid rate `{}`", token.text))
                .with_hint("use <count>/<period>, like 100/m, 10/s, or 5/10s"),
        );
    };
    if period_str.contains('/') {
        return Err(
            ConfigError::at(&token.pos, format!("invalid rate `{}`", token.text))
                .with_hint("use a single `/` between count and period, like 100/m"),
        );
    }
    let count_tok = Token {
        text: count_str.to_owned(),
        ..token.clone()
    };
    let count = parse_positive_count(&count_tok, "rate count", RateLimitSpec::MAX_COUNT)?;
    let period = parse_period(period_str, token, count_str.len() + 1)?;
    if period < RateLimitSpec::MIN_PERIOD {
        return Err(
            ConfigError::at(&token.pos, "rate limit period must be at least 1ms")
                .with_hint("use a period from 1ms to 24h, like 100/m or 20/500ms"),
        );
    }
    if period > RateLimitSpec::MAX_PERIOD {
        return Err(
            ConfigError::at(&token.pos, "rate limit period must be at most 24h")
                .with_hint("use a period from 1ms to 24h, like 1000/h or 5000/24h"),
        );
    }
    Ok((count, period))
}

fn parse_positive_count(token: &Token, what: &str, max: u32) -> Result<u32, ConfigError> {
    if token.text.is_empty() || !token.text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            ConfigError::at(&token.pos, format!("invalid {what} `{}`", token.text))
                .with_hint(format!("use a whole number from 1 to {max}")),
        );
    }
    token
        .text
        .parse::<u32>()
        .ok()
        .filter(|&value| (1..=max).contains(&value))
        .ok_or_else(|| {
            ConfigError::at(
                &token.pos,
                format!("{what} `{}` must be between 1 and {max}", token.text),
            )
        })
}

fn parse_period(period_str: &str, rate: &Token, offset: usize) -> Result<Duration, ConfigError> {
    match period_str {
        "s" => Ok(Duration::from_secs(1)),
        "m" => Ok(Duration::from_secs(60)),
        "h" => Ok(Duration::from_secs(3600)),
        _ => {
            let mut pos = rate.pos.clone();
            if !rate.quoted {
                pos.col += offset;
            }
            let period_tok = Token {
                text: period_str.to_owned(),
                pos,
                ..rate.clone()
            };
            values::duration(&period_tok).map_err(|_| {
                ConfigError::at(
                    &period_tok.pos,
                    format!("invalid rate limit period `{period_str}`"),
                )
                .with_hint("use s, m, h, or a duration like 500ms, 10s, 5m, or 1h")
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::{RateLimitRule, RateLimitSpec, load_str};

    fn rules(body: &str) -> Result<Vec<RateLimitRule>, crate::ConfigError> {
        load_str("G", &format!("http://a.test {{\n{body}\n}}\n"), &|_| None)
            .map(|mut c| std::mem::take(&mut c.sites[0].rate_limits))
    }

    #[test]
    fn parses_site_wide_and_path_scoped_rules_in_order() {
        let got = rules(
            "  rateLimit /api/login 5/m\n\
             rateLimit /api/* /admin/* 60/m {\n    burst 20\n  }\n\
             rateLimit 5/10s\n\
             rateLimit 20/500ms {\n    burst 5\n  }\n\
             rateLimit *.php 1000/h\n\
             rate_limit 10/s\n",
        )
        .unwrap();
        assert_eq!(got.len(), 6);

        assert!(got[0].paths.matches(b"/api/login"));
        assert!(!got[0].paths.matches(b"/api/other"));
        assert_eq!(
            got[0].spec,
            RateLimitSpec {
                count: 5,
                period: Duration::from_secs(60),
                burst: 5,
                emission_interval_ns: 12_000_000_000,
                burst_window_ns: 60_000_000_000,
            }
        );

        assert!(got[1].paths.matches(b"/api/v1"));
        assert!(got[1].paths.matches(b"/admin/panel"));
        assert_eq!(
            got[1].spec,
            RateLimitSpec {
                count: 60,
                period: Duration::from_secs(60),
                burst: 20,
                emission_interval_ns: 1_000_000_000,
                burst_window_ns: 20_000_000_000,
            }
        );

        assert!(got[2].paths.is_any());
        assert_eq!(got[2].spec.count, 5);
        assert_eq!(got[2].spec.period, Duration::from_secs(10));
        assert_eq!(got[2].spec.burst, 5);
        assert_eq!(got[2].spec.emission_interval_ns, 2_000_000_000);
        assert_eq!(got[2].spec.burst_window_ns, 10_000_000_000);

        assert_eq!(got[3].spec.count, 20);
        assert_eq!(got[3].spec.period, Duration::from_millis(500));
        assert_eq!(got[3].spec.burst, 5);
        assert_eq!(got[3].spec.emission_interval_ns, 25_000_000);
        assert_eq!(got[3].spec.burst_window_ns, 125_000_000);
        assert_eq!(got[3].spec.burst_tolerance_ns(), 100_000_000);

        assert!(got[4].paths.matches(b"/wp-login.php"));
        assert_eq!(got[4].spec.period, Duration::from_secs(3600));
        assert_eq!(got[4].spec.emission_interval_ns, 3_600_000_000);

        assert_eq!(got[5].spec.count, 10);
        assert_eq!(got[5].spec.period, Duration::from_secs(1));
        assert_eq!(got[5].spec.emission_interval_ns, 100_000_000);
    }

    #[test]
    fn exact_boundary_values_succeed() {
        let got = rules(
            "  rateLimit 1/1ms {\n    burst 1\n  }\n\
             rateLimit 1000000/1ms\n\
             rateLimit 1/24h {\n    burst 365\n  }\n\
             rateLimit 10000000/10ms\n",
        )
        .unwrap();
        assert_eq!(got[0].spec.emission_interval_ns, 1_000_000);
        assert_eq!(got[0].spec.burst_window_ns, 1_000_000);
        assert_eq!(got[0].spec.burst_tolerance_ns(), 0);
        assert_eq!(got[1].spec.emission_interval_ns, 1);
        assert_eq!(
            got[2].spec.burst_window_ns,
            RateLimitSpec::MAX_BURST_WINDOW_NS
        );
        assert_eq!(got[3].spec.emission_interval_ns, 1);
        assert_eq!(got[3].spec.burst_window_ns, 10_000_000);
    }

    #[test]
    fn non_divisible_rates_round_emission_interval_up() {
        let got = rules("  rateLimit 3/1s {\n    burst 3\n  }").unwrap();
        assert_eq!(got[0].spec.emission_interval_ns, 333_333_334);
        assert_eq!(got[0].spec.burst_window_ns, 1_000_000_002);
        assert_eq!(got[0].spec.burst_tolerance_ns(), 666_666_668);
    }

    #[test]
    fn fail_closed_on_invalid_rates_periods_bursts_and_overflows() {
        for (line, needle) in [
            ("  rateLimit", "needs a request rate"),
            ("  rateLimit /api/*", "needs a request rate"),
            ("  rateLimit 100/m extra", "takes one rate"),
            ("  rateLimit 100", "invalid rate"),
            ("  rateLimit 100/m/s", "invalid rate"),
            ("  rateLimit 0/s", "between 1 and"),
            ("  rateLimit -5/s", "invalid rate count"),
            ("  rateLimit +5/s", "invalid rate count"),
            ("  rateLimit 1.5/s", "invalid rate count"),
            ("  rateLimit 10000001/s", "between 1 and"),
            ("  rateLimit 999999999999999/s", "between 1 and"),
            ("  rateLimit 10/0s", "at least 1ms"),
            ("  rateLimit 10/0ms", "at least 1ms"),
            ("  rateLimit 10/0m", "at least 1ms"),
            ("  rateLimit 10/0h", "at least 1ms"),
            ("  rateLimit 10/-5s", "invalid rate limit period"),
            ("  rateLimit 10/ms", "invalid rate limit period"),
            ("  rateLimit 10/1d", "invalid rate limit period"),
            ("  rateLimit 10/25h", "at most 24h"),
            ("  rateLimit 10/86401s", "at most 24h"),
            (
                "  rateLimit 10/999999999999999999999s",
                "invalid rate limit period",
            ),
            (
                "  rateLimit 1000001/1ms",
                "exceeds 1 request per nanosecond",
            ),
            ("  rateLimit 10/s {\n    burst 0\n  }", "between 1 and"),
            ("  rateLimit 10/s {\n    burst -1\n  }", "invalid burst"),
            ("  rateLimit 10/s {\n    burst +5\n  }", "invalid burst"),
            (
                "  rateLimit 10/s {\n    burst 10000001\n  }",
                "between 1 and",
            ),
            (
                "  rateLimit 10/s {\n    burst 999999999999\n  }",
                "between 1 and",
            ),
            ("  rateLimit 10/s {\n    burst\n  }", "needs a value"),
            ("  rateLimit 10/s {\n    burst 5 6\n  }", "takes one value"),
            (
                "  rateLimit 10/s {\n    burst 5\n    burst 10\n  }",
                "set twice",
            ),
            (
                "  rateLimit 10/s {\n    burst 5 {\n    }\n  }",
                "does not take a block",
            ),
            ("  rateLimit 1/24h {\n    burst 366\n  }", "365 day maximum"),
            ("  rateLimit /a/*/b 10/s", "unsupported path pattern"),
            (
                "  rateLimit 10/s {\n    window 1m\n  }",
                "unknown rate limit option",
            ),
        ] {
            let err = rules(line).unwrap_err();
            assert!(
                err.message.contains(needle),
                "expected `{needle}` for:\n{line}\ngot: {err}"
            );
        }
    }

    #[test]
    fn rate_limit_block_option_typo_suggests_burst() {
        let err = rules("  rateLimit 10/s {\n    brust 5\n  }").unwrap_err();
        assert_eq!(err.hint.as_deref(), Some("did you mean `burst`?"));
        assert_eq!((err.pos.line, err.pos.col), (3, 5));

        // Empty block defaults burst to count.
        let empty_block = rules("  rateLimit 100/m {\n  }").unwrap();
        assert_eq!(empty_block[0].spec.burst, 100);
        assert_eq!(empty_block[0].pos.line, 2);

        // Overflow error points at the offending burst argument.
        let overflow = rules("  rateLimit 1/24h {\n    burst 366\n  }").unwrap_err();
        assert_eq!((overflow.pos.line, overflow.pos.col), (3, 11));
    }
}
