//! Exact public Caphfile names and their original compiler names. Names
//! are resolved only within their own context; values, paths, headers and
//! quoted bodies are never rewritten. Unknown names remain errors, with
//! suggestions using the preferred spelling.

use crate::{ConfigError, lexer::Token, suggest};

pub(crate) struct Keywords(pub &'static [(&'static str, &'static str)]);

impl Keywords {
    pub fn preferred<'a>(&self, name: &'a str) -> &'a str {
        self.0
            .iter()
            .find(|(_, original)| *original == name)
            .map_or(name, |(preferred, _)| *preferred)
    }

    pub fn resolve<'a>(&self, name: &'a str) -> &'a str {
        self.0
            .iter()
            .find(|(preferred, _)| *preferred == name)
            .map_or(name, |(_, original)| *original)
    }

    pub fn unknown(&self, name: &Token, what: &str) -> ConfigError {
        let known: Vec<_> = self
            .0
            .iter()
            .flat_map(|(preferred, original)| [*preferred, *original])
            .collect();
        let error = ConfigError::at(&name.pos, format!("unknown {what} `{}`", name.text));
        match suggest::closest(&name.text, &known) {
            Some(found) => {
                let preferred = self
                    .0
                    .iter()
                    .find(|(p, o)| *p == found || *o == found)
                    .map_or(found, |(p, _)| *p);
                error.with_hint(format!("did you mean `{preferred}`?"))
            }
            None => error.with_hint(format!(
                "expected one of: {}",
                self.0
                    .iter()
                    .map(|(p, _)| *p)
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

pub(crate) const SITE: Keywords = Keywords(&[
    ("reverseProxy", "proxy"),
    ("serveFiles", "files"),
    ("module", "module"),
    ("reply", "respond"),
    ("compress", "encode"),
    ("redirect", "redirect"),
    ("rewrite", "rewrite"),
    ("responseHeader", "header"),
    ("rateLimit", "rate_limit"),
    ("tls", "tls"),
    ("cache", "cache"),
    ("hsts", "hsts"),
    ("import", "import"),
]);

pub(crate) const GLOBAL: Keywords = Keywords(&[
    ("adminSocket", "admin"),
    ("accessLog", "access_log"),
    ("maxConnections", "max_connections"),
    ("maxConnectionsPerClient", "max_connections_per_ip"),
    ("httpPort", "http_port"),
    ("httpsPort", "https_port"),
    ("email", "email"),
    ("trustedProxies", "trusted_proxies"),
    ("timeouts", "timeouts"),
    ("http2", "http2"),
    ("certificateAuthority", "acme_ca"),
    ("certificateAuthorityRoot", "acme_ca_root"),
    ("certificateProfile", "acme_profile"),
    ("storage", "storage"),
    ("dnsValidation", "acme_dns"),
    ("alert", "alert"),
]);

pub(crate) const SERVER_TIMEOUTS: Keywords = Keywords(&[
    ("readHeader", "read_header"),
    ("idle", "idle"),
    ("bodyIdle", "body_idle"),
    ("shutdownGrace", "grace"),
    ("minBodyRate", "min_body_rate"),
]);

pub(crate) const HTTP2: Keywords =
    Keywords(&[("altSvc", "alt_svc"), ("contentLength", "content_length")]);

pub(crate) const PROXY: Keywords = Keywords(&[
    ("loadBalance", "balance"),
    ("retry", "retry"),
    ("timeouts", "timeout"),
    ("requestHeader", "header_up"),
    ("responseHeader", "header_down"),
    ("healthCheck", "health"),
    ("tlsServerName", "tls_server_name"),
    ("tlsCa", "tls_ca"),
    ("transport", "transport"),
]);

pub(crate) const PROXY_TIMEOUTS: Keywords = Keywords(&[
    ("connect", "connect"),
    ("responseHeader", "response_header"),
    ("idle", "idle"),
    ("keepAlive", "keepalive"),
]);

pub(crate) const BALANCE: Keywords = Keywords(&[
    ("roundRobin", "round_robin"),
    ("random", "random"),
    ("first", "first"),
    ("leastBusy", "least_conn"),
    ("weighted", "weighted"),
    ("adaptive", "p2c_ewma"),
    ("ipHash", "ip_hash"),
    ("uriHash", "uri_hash"),
    ("byHeader", "header"),
]);

pub(crate) const FILES: Keywords = Keywords(&[("tryFiles", "try"), ("indexFiles", "index")]);
pub(crate) const COMPRESS: Keywords = Keywords(&[("minimumSize", "minimum_length")]);
pub(crate) const CACHE: Keywords = Keywords(&[("maxEntrySize", "max_entry")]);
pub(crate) const RATE_LIMIT: Keywords = Keywords(&[("burst", "burst")]);

#[cfg(test)]
mod tests;
