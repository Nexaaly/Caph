//! `cache [size] [{ max_entry <size> }]`: an in-memory shared HTTP cache
//! (RFC 9111) in front of a site's proxy routes. Only what the origin marks
//! cacheable is stored, so turning it on never caches a private page.

use crate::{ConfigError, compile::one_arg, model::CacheSpec, names, parse::Directive, values};

/// The smallest budget worth a cache: a few entries of a few KiB.
const MIN_SIZE: u64 = 64 << 10;

pub(crate) fn cache(d: &Directive) -> Result<CacheSpec, ConfigError> {
    let mut spec = match d.args.as_slice() {
        [] => CacheSpec::new(CacheSpec::DEFAULT_SIZE),
        [size] => {
            let bytes = values::size(size)?;
            if bytes < MIN_SIZE {
                return Err(ConfigError::at(
                    &size.pos,
                    format!("a cache of `{}` holds almost nothing", size.text),
                )
                .with_hint("use at least 64KiB, or leave the size out for 64MiB"));
            }
            CacheSpec::new(bytes)
        }
        [_, extra, ..] => {
            return Err(ConfigError::at(&extra.pos, "`cache` takes one size")
                .with_hint("use cache 256MB with maxEntrySize 8MB"));
        }
    };
    for option in d.block.as_deref().unwrap_or_default() {
        match names::CACHE.resolve(&option.name.text) {
            "max_entry" => {
                let arg = one_arg(option)?;
                let bytes = values::size(arg)?;
                if bytes == 0 || bytes > spec.size {
                    return Err(ConfigError::at(
                        &arg.pos,
                        "maxEntrySize must be above zero and at most the cache size",
                    ));
                }
                spec.max_entry = bytes;
            }
            _ => return Err(names::CACHE.unknown(&option.name, "cache option")),
        }
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use crate::{CacheSpec, load_str};

    fn cache(site: &str) -> Result<Option<CacheSpec>, String> {
        load_str(
            "G",
            &format!("a.com {{\n{site}\n  proxy 127.0.0.1:9\n}}\n"),
            &|_| None,
        )
        .map(|c| c.sites[0].cache.clone())
        .map_err(|e| e.message)
    }

    #[test]
    fn cache_forms_and_defaults() {
        assert_eq!(cache("").unwrap(), None);
        assert_eq!(
            cache("  cache").unwrap(),
            Some(CacheSpec {
                size: 64 << 20,
                max_entry: 4 << 20
            })
        );
        assert_eq!(
            cache("  cache 1GiB { \n max_entry 32MiB\n }").unwrap(),
            Some(CacheSpec {
                size: 1 << 30,
                max_entry: 32 << 20
            })
        );
    }

    #[test]
    fn cache_mistakes_are_explained() {
        for (site, message) in [
            ("  cache 1KB", "holds almost nothing"),
            ("  cache 64MB 1MB", "takes one size"),
            (
                "  cache 1MB {\n max_entry 2MB\n }",
                "at most the cache size",
            ),
            ("  cache {\n max_size 2MB\n }", "unknown cache option"),
            ("  cache\n  cache", "set twice"),
        ] {
            let error = cache(site).unwrap_err();
            assert!(error.contains(message), "{site}: {error}");
        }
    }
}
