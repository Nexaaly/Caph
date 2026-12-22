# Deploying Caph

For your first app, begin with [Use Caph](../docs/getting-started.md) and
[Write your Caphfile](../docs/configuration.md).

## Install a service on this server

From the project folder, after building a binary for this machine:

```sh
sudo install -m 755 target/release/caph /usr/local/bin/caph
caph completion install
sudo useradd --system --home-dir /var/lib/caph --no-create-home --shell /usr/sbin/nologin caph
sudo install -d -m 755 /etc/caph
sudo install -o root -g caph -m 640 examples/production.Caphfile /etc/caph/Caphfile
sudoedit /etc/caph/Caphfile
sudo -u caph caph check --config /etc/caph/Caphfile
sudo install -m 644 deploy/caph.service /etc/systemd/system/caph.service
sudo systemctl daemon-reload
sudo systemctl enable --now caph
sudo caph status --config /etc/caph/Caphfile
```

Create the service user only once; skip `useradd` if it already exists.
Replace the example domain, email and app port before starting. The app
must be running, DNS must point at the server, and TCP 80/443 plus UDP 443
must be reachable. The unit creates the private certificate storage and
admin socket directory and restarts the service after a failure.

For an ARM64 server use the ARM build shown below instead of the native
`target/release/caph` binary. This setup does not install or start your app.
Run `tools/gate.sh` before each deployment from a source checkout.

## Operate the service

```sh
sudo caph check --config /etc/caph/Caphfile
sudo systemctl reload caph
sudo caph status --config /etc/caph/Caphfile
sudo journalctl -u caph -f
sudo systemctl stop caph
```

`reload` applies a valid Caphfile without dropping active requests. An
invalid file or failed bind keeps the current configuration serving.
`caph version` reports the installed executable; `status.version`
reports the running process, which can still be an older version.

## Install or upgrade over SSH

| File | Goes to | What |
|---|---|---|
| `caph.service` | `/etc/systemd/system/` | systemd unit: `Type=notify` (ready once listeners are bound), `WatchdogSec=60` (restarted if frozen or a task is stuck), user `caph`, only `CAP_NET_BIND_SERVICE`, read-only system, state in `/var/lib/caph`, admin socket in `/run/caph` |
| `install.sh` | (runs locally) | copies binary, Caphfile and unit over SSH, checks the Caphfile on the server first, upgrades a running service when the unit is unchanged; otherwise restarts |
| `nftables.conf` | `/etc/nftables.conf` | host firewall: 22, 80, 443/tcp and 443/udp (QUIC) in (with commented port 53 rules for `dnsValidation`), everything out |
| `staging/Caphfile.staging` | `/etc/caph/Caphfile` | example staging soak config with Let's Encrypt staging, shortlived certificates and DNS-01 |

`caph upgrade --config /etc/caph/Caphfile` asks the running process to
check the newly installed `/usr/local/bin/caph`, then hand its listener
descriptors to that binary. Use `--binary PATH` to select a different replacement.
The command reports the new PID or an error. A failed check or a child that
cannot bind a new port leaves the old process serving. The installer prints
whether it used this handover or a systemd restart. Do not turn an upgrade
failure into an automatic restart: that would lose the running service.

The installer also calls the binary's built-in completion installer for
the SSH login user. Open a new Bash session to use Tab completion.

TCP listening sockets and their queued connections stay open through the
handover. Existing TCP connections drain in the old process for at most the
configured grace period. HTTP/3 connections cannot migrate: the old process
stops reading its UDP sockets when the child takes over, so QUIC clients must
reconnect (or fall back to TCP). The admin socket is inherited as well, so
`status` reaches the new process after the old admin task stops.

Run `tools/gate.sh` first: every test, strict (a missing dev tool fails instead of skipping).

```sh
export CARGO_TARGET_DIR=/tmp/caph-target
tools/gate.sh
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.36 -p caph
deploy/install.sh myserver "$CARGO_TARGET_DIR/aarch64-unknown-linux-gnu/release/caph" examples/production.Caphfile

ssh myserver 'sudo caph status --config /etc/caph/Caphfile'   # certificates (expiry, renew_at, CA window), anomalies, panics
ssh myserver 'sudo journalctl -u caph -f'                     # logs
ssh myserver 'sudo caph log-level debug --config /etc/caph/Caphfile'
```

Changing the firewall: apply with a rollback armed, so a mistake cannot lock SSH out:

```sh
scp deploy/nftables.conf myserver:/tmp/ && ssh myserver '
  sudo nft -c -f /tmp/nftables.conf &&
  sudo systemd-run --unit=nft-rollback --on-active=120 /usr/sbin/nft flush ruleset &&
  sudo nft -f /tmp/nftables.conf'
ssh myserver true && ssh myserver 'sudo systemctl stop nft-rollback.timer && sudo install -m 755 /tmp/nftables.conf /etc/nftables.conf'
```

## Load testing a staging soak

The staging Caphfile allows 2,048 connections per IPv4 address or IPv6 /64,
so a single generator can exercise 600–1,400 concurrent connections while
retaining a hard limit. Caph's general default is still 512. Choose the
production value from the expected clients behind each NAT address; raising
the limit admits more concurrent memory and upstream work.

For a capacity benchmark, disable this cap in the isolated test Caphfile
(`maxConnectionsPerClient off`, as in `bench/conf/Caphfile`), and verify the
effective value with `caph status` before starting. Test admission
protection separately with the cap enabled. Report successful requests,
failed requests and refused connections separately: a refused connection
counter does not count failed HTTP requests one for one.

Match access logging, response size, compression threshold, protocol and
origin placement when comparing CPU per request. Tiny responses
are below the default `compress` threshold of 512 bytes. A loopback origin
served by the same Caph process counts both the proxy and origin work
in that process's CPU total. A flat memory trace during a bounded run shows
no growth during that run; it does not establish the absence of all leaks.
After a sustained fall in connection load, GNU builds attempt to return
free allocator pages; live state and fragmentation can keep RSS above startup.
Caph also disables transparent huge pages for its own process before
starting threads, so a host configured with THP `always` cannot promote sparse
buffer pools back into large resident regions after a trim. The host's global
policy is not changed; `/proc/<pid>/status` reports `THP_enabled: 0`.

## Host hardening for SYN floods and Sockstress

Caph handles application and slow transport abuse inside the server out of the
box: `maxConnectionsPerClient` bounds concurrent sockets per client, `rateLimit`
bounds request bursts, `readHeader` bounds headers and handshakes across
HTTP/1.1, TLS, HTTP/2, QUIC, and HTTP/3, `minBodyRate` drops stalled or dripping
bodies, `TCP_USER_TIMEOUT` (`30s`) terminates stuck zero window TCP sockets in
the kernel, and `SO_LINGER` abort teardown clears confirmed slow attack sockets
without leaving `FIN-WAIT-1` orphans. Caph keeps `TCP_DEFER_ACCEPT` off so
silent connections still reach `accept` and count against
`maxConnectionsPerClient`.

To protect the host kernel against volumetric SYN floods and connection table
exhaustion in front of Caph, add a sysctl drop in at `/etc/sysctl.d/99-caph.conf`:

```ini
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.core.somaxconn = 4096
net.ipv4.tcp_max_orphans = 16384
net.ipv4.tcp_orphan_retries = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_synack_retries = 2
```

Apply the values with `sudo sysctl --system`. Setting
`net.ipv4.tcp_orphan_retries = 1` and `net.ipv4.tcp_fin_timeout = 15` reclaims
orphaned `FIN-WAIT-1` sockets quickly even for connections outside Caph.

For volumetric connection floods, you can also cap new TCP connections per
source IP in `deploy/nftables.conf` inside `chain input` right before the
`tcp dport { 22, 80, 443 } accept` rule:

```nft
tcp dport { 80, 443 } ct state new meter flood4 { ip saddr limit rate over 60/second burst 120 packets } drop
tcp dport { 80, 443 } ct state new meter flood6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 60/second burst 120 packets } drop
```

For sustained volumetric SYN floods, add an `nftables` `synproxy` rule in the
`raw` table (with `net.netfilter.nf_conntrack_tcp_loose = 0`) so spoofed SYN
packets never allocate conntrack entries. Tune the per source rate to match
NAT gateways serving legitimate users.
