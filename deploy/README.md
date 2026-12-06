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
