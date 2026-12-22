# CLI and admin interface

This documents the public operations and status schema for Caph 1.0.0.
The [Caphfile reference](caphfile.md) defines configuration, HTTP behavior,
timeouts, trust boundaries and compatibility aliases. [Release rules](releases.md)
define how changes to these interfaces affect the version.

## CLI

`caph help` prints command usage. The stable commands are:

| Command | Purpose and options |
| --- | --- |
| `run` | Serve the Caphfile; `--config PATH` or `-c PATH`. |
| `check` | Validate configuration and certificate files; config option and `--offline` to skip advisory DNS lookups. |
| `reload` | Validate and atomically reload the Caphfile; config option. |
| `upgrade` | Hand over listeners to a replacement binary; config option and optional `--binary PATH`. |
| `status` | Print the running process's JSON status; config option. |
| `renew NAME` | Request renewal of an automatic certificate; config option. Acceptance does not mean issuance has completed. |
| `alert-test` | Deliver a test to the configured alert target; config option. |
| `log-level LEVEL` | Set `error`, `warn`, `info` or `debug`; config option. |
| `reverseProxy` | Serve without a Caphfile using `--listen PORT\|ADDR` and one or more `--to APP` options. |
| `import-caddy CADDYFILE` | Translate the supported Caddyfile subset to stdout; translation notes go to stderr. |
| `version` | Print `caph X.Y.Z` for the invoked binary. |
| `help` | Print usage. |
| `completion bash` | Print the embedded Bash completion script. |
| `completion install` | Install it for the invoking user and enable it in Bash startup files. |

The original `proxy` command remains an alias for `reverseProxy`;
`--from` remains an alias for `--listen`. Without an explicit config path,
the CLI uses `./Caphfile` (falling back to `./Gatefile`) when present,
otherwise `/etc/caph/Caphfile` (falling back to `/etc/caph/Gatefile` when
present).
`CAPH_LOG=error|warn|info|debug` selects the startup log level.
`CAPH_COMPLETION=off` disables automatic completion setup. Normal
interactive Bash operations install completion for a non-root user; serving,
help/version, redirected output and translation do not run setup. See
[Bash completion](bash-completion.md) for the exact behavior and paths.

Exit 0 means successful completion; for `run` it means a clean stop. Exit 2
reports an invalid CLI invocation, unreadable/invalid configuration or
failed translation. Exit 1 reports operational failure, including failure
to contact the admin socket. Human help, notes, diagnostics and `check`
output are prose; scripts should use exit codes and the status JSON.
Missing DNS readiness does not make an otherwise valid `check` fail:
the DNS advice is advisory.

## Transport and operations

The admin API speaks HTTP/1.1 over the `adminSocket` Unix socket, created
with mode 0600. There is no TCP admin listener. Requests use the methods
and paths below, with an empty body. Responses are JSON, have
`Content-Type: application/json`, and close the connection. An operation
error is an object containing `error` (string); its prose is not a stable
machine error identifier. Unknown method/path pairs return 404. Malformed
HTTP requests are closed without an API response.

| Method and path | Successful response | Error statuses |
| --- | --- | --- |
| `GET /status` | 200 with the status object below. | 500 if status generation fails. |
| `POST /reload` | 200 with `generation` (integer). | 400 if reload fails; 503 during shutdown. |
| `POST /upgrade` | 200 with the new `pid` (integer). | 400 if handover fails; 503 during shutdown. |
| `POST /upgrade/<hex-path>` | As above, selecting a binary path encoded as hexadecimal Unix path bytes; the CLI emits lowercase hex. | 400 for an invalid path or failed handover; 503 during shutdown. |
| `POST /log-level/<level>` | 200 with `log_level` (string). | 400 for an invalid level. |
| `POST /renew/<name>` | 200 with `renewing` (string). | 404 when no automatic certificate unit has that name. |
| `POST /alert/test` | 200 with redacted `sent_to` (string) and target HTTP `status` (integer). | 502 if test delivery fails. |

Renewal acceptance queues work; check certificates and errors in status
for completion. Upgrade acceptance means the child reached readiness;
existing QUIC connections reconnect because transport state cannot be
handed between processes. The development-only `debug-panics` endpoints
are outside the production compatibility contract.

## Status fields

Numbers below are nonnegative JSON integers. Times are UTC RFC 3339
strings with milliseconds. `?` means the value can be null; an explicitly
optional field may be absent. Fields with diagnostic strings do not
promise stable prose. Counters are process-local and reset with a new
process; snapshots read live state and are not a transaction across all
counters. Object field order and array order are not an API promise.
Consumers should ignore unknown fields and tolerate new diagnostic values.

| Top-level field | Type and meaning |
| --- | --- |
| `pid` | Integer; running process ID. |
| `version` | String; running binary's SemVer version. |
| `generation` | Integer; current compiled-config generation. |
| `connections` | Integer; live connection counter. Use `admission.open` for all admitted connections, including parked sockets. |
| `admission` | Object; caps, counts and refusals. |
| `config` | Object; loaded source files and reload state. |
| `sites` | Array of strings; configured site names. |
| `certificates` | Array of managed certificate-unit objects. |
| `acme` | Object; issuer, account and delegated DNS status. |
| `log_level` | String; current level. |
| `panics` | Integer; counted panics. |
| `tasks` | Array of supervised-task objects. |
| `upstreams` | Array of upstream breaker/counter objects. |
| `health_checks` | Array of active probe objects. |
| `caches` | Array of response-cache objects. |
| `rate_limits` | Array of per visitor rate limit rule objects. |
| `certificates_at_risk` | Array of objects with `name` (string) and `expires` (time), checking certificates actually served, including file certificates. |
| `alerts` | Object; target and delivery state. |
| `anomalies` | Array of counted failure-signature objects. |

`admission` contains `open`, `max_connections`, `clients` (integers),
`max_connections_per_ip` (integer?, null means disabled), `refused`
(object with integer `max_connections` and `max_connections_per_ip`
counters), and `top_clients` (array of objects with `client` string and
`open` integer). IPv6 client keys use a /64 prefix.

`config` contains `path` (string?), `generation` (integer), `loaded_at`
(time), `files` (array of objects with `file` and `sha256` strings),
`on_disk` (string?, `unchanged`, `changed` or diagnostic `invalid: ...`),
`last_reload` (object? with `at` time and either `generation` integer or
`error` string), and `warnings` (array of strings).

Each managed certificate contains `name` (string), `names` (string array),
`expires` and `renew_at` (time?), `renewal_window` (object? with `start` and
`end` times), `method` (string), and `failures` (integer). Optional fields
are `renewal_explanation` (URL string), `dormant` (true when a wildcard
serves the exact unit), `dns` (readiness string), `last_error` (object with
`at` time and `message` string), and `retry_at` (time?). A dormant exact
unit can have null expiry even while its wildcard serves a valid certificate.

`acme` contains `directory` (URL string), `account` (URL string?), `caa`
(string?) and `dns` (object?). DNS contains `zone`, `ns`, `listening`
(strings) and `bases` (array of objects with `base`, `record`, `readiness`
strings). Readiness is `unknown`, `ready` or diagnostic `not ready: ...`.

Each task contains `name`, `state` (strings), `restarts`,
`since_heartbeat_s` (integers), and optional `last_crash` (object with
`at` time and `message` string). State is `running`, `restarting`, `stuck`
or `stopped`. Task names depend on configured listeners and workers.

Each upstream contains `address` (string), and `in_flight`,
`connect_failures`, `gateway_failures`, `down_for_s` (integers). Failure
counts describe the circuit breaker's current consecutive failures.
Each health check contains `upstream`, `path`, `state` (strings, state
`up` or `down`); optional `checked` (time) and either `status` (HTTP integer)
or `error` (string) describe its last probe.

Each cache contains `site` (string), and `size`, `max_entry`, `entries`,
`bytes`, `hits`, `misses` (integers). Sizes are bytes; counts and occupancy
describe the current cache instance, which may survive config reloads.

Each rate limit contains `site` (string), `paths` (string; `*` for a site wide
rule, or space joined canonical patterns), and `count`, `period_ms`, `burst`,
`allowed`, `limited`, `active_clients` (integers). `period_ms` is the
configured period in whole milliseconds, `allowed` and `limited` count
requests since the limiter instance started, and `active_clients` counts
visitors currently holding an unrefilled bucket. Unchanged rules keep their
limiter instance across config reloads.

`alerts` contains `target`, `format` (string?), `sent`, `retried`,
`rejected`, `dropped`, `queued` (integers), `last_sent` (time?) and
`last_error` (string?). The target string is redacted.
Each anomaly contains `signature` (string), `count` (integer), `blame`
(`ours` or `peer` string), and `last_seen` (time). Signature strings can
change as diagnostics improve and do not form an exhaustive enum.

Observability is exposed through this JSON interface and access logs.
A Prometheus `/metrics` endpoint is not implemented in 1.0.0.
