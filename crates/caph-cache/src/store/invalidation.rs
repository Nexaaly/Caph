//! Unsafe-method invalidation, including same-origin secondary URIs.

use super::*;

impl Cache {
    /// RFC 9111 section 4.4: non-error unsafe responses invalidate the target
    /// and same-origin Location/Content-Location URIs, never another origin.
    pub fn invalidate(&self, req: &Request<'_>, status: u16, headers: &[(&[u8], &[u8])]) {
        if matches!(req.method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE")
            || !(200..400).contains(&status)
        {
            return;
        }
        let Some(mut targets) = KeyRef::new(&Request {
            method: b"GET",
            ..*req
        })
        .map(|k| vec![k.owned()]) else {
            return;
        };
        for (_, v) in headers.iter().filter(|(n, _)| {
            n.eq_ignore_ascii_case(b"location") || n.eq_ignore_ascii_case(b"content-location")
        }) {
            if let Some(target) = same_origin_target(req, v)
                && let Some(key) = KeyRef::new(&Request {
                    method: b"GET",
                    target: &target,
                    ..*req
                })
            {
                targets.push(key.owned());
            }
        }
        for key in targets {
            let idx = self.shard(&key);
            let mut shard = self.shards[idx].lock().unwrap_or_else(|p| p.into_inner());
            if let Some((_, sender)) = shard.inflight.remove(&key) {
                sender.send_replace(Some(false));
            }
            shard.remove_key(&key);
        }
    }
}

fn same_origin_target(req: &Request<'_>, value: &[u8]) -> Option<Vec<u8>> {
    let raw = if value.starts_with(b"/") && !value.starts_with(b"//") {
        value.to_vec()
    } else if value.windows(3).any(|w| w == b"://") {
        let sep = b"://";
        let pos = value.windows(sep.len()).position(|w| w == sep)?;
        if !value[..pos].eq_ignore_ascii_case(req.scheme) {
            return None;
        }
        let rest = &value[pos + 3..];
        let end = rest
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(rest.len());
        if !rest[..end].eq_ignore_ascii_case(req.authority) {
            return None;
        }
        if end == rest.len() {
            b"/".to_vec()
        } else if rest[end] == b'?' {
            [b"/".as_slice(), &rest[end..]].concat()
        } else {
            rest[end..].to_vec()
        }
    } else if !value.is_empty() && !value.contains(&b':') && !value.contains(&b'#') {
        let base = req.target.split(|&b| b == b'?').next()?;
        let end = base.iter().rposition(|&b| b == b'/')?;
        [base[..=end].as_ref(), value].concat()
    } else {
        return None;
    };
    let parsed = caph_http::uri::parse_target(&raw).ok()?;
    if parsed.form != caph_http::uri::TargetForm::Origin {
        return None;
    }
    Some(parsed.forward_target().into_bytes())
}
