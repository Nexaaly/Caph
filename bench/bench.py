#!/usr/bin/env python3
"""Reverse-proxy benchmark: Caph against nginx, HAProxy, Caddy, rpxy and
Pingora, in the same environment, measuring speed and what it costs.

    bench/bench.py                               every proxy, every scenario
    bench/bench.py caph nginx caph       a subset, interleaved (A/B/A)
    bench/bench.py --scenarios h1,idle nginx     some scenarios
    DURATION=20 bench/bench.py                   longer runs

Method (README.md has the reasoning):

- Every proxy runs in Docker with host networking and the same limits: pinned
  to physical cores 4-7 (siblings idle), nofile 1048576. Caph and Pingora
  run as mounted binaries in debian:bookworm-slim, nginx and HAProxy in their
  Debian (glibc) images, Caddy in its official image, rpxy's binary directly
  (its entrypoint script would force RUST_LOG=info).
- One origin (nginx, 4 cores + siblings) and one load generator (oha, 8
  cores + siblings), each pinned apart from the proxy.
- Resources come from the proxy container's cgroup, the same way for all:
  CPU from cpu.stat (all threads and worker processes), memory sampled from
  memory.current every 50 ms, and memory.stat's anon (heap) and sock (socket
  buffers) at the end of each run.
- A request only counts when it got a 2xx. Other statuses and connection
  errors are reported as errors (rpxy #551: oha "succeeded" on 502s).
- Logs must be off for everyone: the lines each proxy printed during the runs
  are counted and reported, so a proxy logging per request shows up.
"""

import argparse
import asyncio
import json
import os
import resource
import socket
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
WORK = Path("/tmp/caph-bench")
CERTS = WORK / "certs"
DATA = WORK / "data"

PROXY_CPUS = os.environ.get("PROXY_CPUS", "4-7")
BACKEND_CPUS = "0-3,16-19"
LOAD_CPUS = "8-15,24-31"
DURATION = int(os.environ.get("DURATION", "10"))
RATE = int(os.environ.get("RATE", "40000"))
SWEEP = [int(c) for c in os.environ.get("SWEEP", "64,256,1024").split(",")]
IDLE = int(os.environ.get("IDLE", "10000"))
HOST = "bench.local"


@dataclass
class Proxy:
    name: str
    plain: int
    tls: int
    image: str
    args: list = field(default_factory=list)
    mounts: dict = field(default_factory=dict)
    env: dict = field(default_factory=dict)
    entrypoint: str | None = None


def proxies() -> dict:
    conf = BENCH / "conf"
    # Built against glibc 2.36 so it runs in bookworm.
    caph = ROOT / "target/x86_64-unknown-linux-gnu/release/caph"
    pingora = BENCH / "pingora/target/release/pingora-bench"
    # CAPH_BASE=<binary>: another build (an older commit) as `caph-base`,
    # same config and cores, to A/B two builds interleaved in one run.
    base = os.environ.get("CAPH_BASE")
    extra = []
    if base:
        extra.append(Proxy("caph-base", 8005, 8445, "debian:bookworm-slim",
                           entrypoint="/usr/local/bin/caph",
                           args=["run", "--config", "/etc/caph/Caphfile"], env={"CAPH_LOG": "warn"},
                           mounts={Path(base).resolve(): "/usr/local/bin/caph",
                                   conf / "Caphfile": "/etc/caph/Caphfile"}))
    return {
        p.name: p
        for p in extra + [
            Proxy("nginx", 8001, 8441, "nginx:1.29", mounts={conf / "nginx.conf": "/etc/nginx/nginx.conf"}),
            Proxy("caddy", 8002, 8442, "caddy:2.10", env={"GOMAXPROCS": "4"},
                  mounts={conf / "Caddyfile": "/etc/caddy/Caddyfile"}),
            Proxy("haproxy", 8003, 8443, "haproxy:3.2",
                  mounts={conf / "haproxy.cfg": "/usr/local/etc/haproxy/haproxy.cfg"}),
            Proxy("rpxy", 8004, 8444, "jqtype/rpxy:latest", entrypoint="/rpxy/bin/rpxy",
                  args=["--config", "/etc/rpxy.toml"], env={"RUST_LOG": "warn"},
                  mounts={conf / "rpxy.toml": "/etc/rpxy.toml"}),
            Proxy("caph", 8005, 8445, "debian:bookworm-slim", entrypoint="/usr/local/bin/caph",
                  args=["run", "--config", "/etc/caph/Caphfile"], env={"CAPH_LOG": "warn"},
                  mounts={caph: "/usr/local/bin/caph", conf / "Caphfile": "/etc/caph/Caphfile"}),
            Proxy("pingora", 8006, 8446, "debian:bookworm-slim", entrypoint="/usr/local/bin/pingora-bench",
                  args=["-c", "/etc/pingora.yaml"],
                  mounts={pingora: "/usr/local/bin/pingora-bench", BENCH / "pingora/pingora.yaml": "/etc/pingora.yaml"}),
        ]
    }


def sh(*args, check=True, capture=True) -> str:
    result = subprocess.run(args, check=check, text=True, capture_output=capture)
    return result.stdout if capture else ""


def docker_run(name, image, cpus, args=(), mounts=None, env=None, entrypoint=None) -> str:
    cmd = ["docker", "run", "-d", "--platform", "linux/amd64", "--name", name, "--network", "host",
           "--cpuset-cpus", cpus,
           "--ulimit", "nofile=1048576:1048576"]
    for host, container in (mounts or {}).items():
        cmd += ["-v", f"{host}:{container}:ro"]
    for key, value in (env or {}).items():
        cmd += ["-e", f"{key}={value}"]
    if entrypoint:
        cmd += ["--entrypoint", entrypoint]
    return sh(*cmd, image, *args).strip()


def remove(*names):
    subprocess.run(["docker", "rm", "-f", *names], capture_output=True)


# ---------------------------------------------------------------- fixtures


def certificates():
    """One ECDSA P-256 certificate for bench.local, shared by every proxy."""
    CERTS.mkdir(parents=True, exist_ok=True)
    pem, key = CERTS / "bench.local.pem", CERTS / "bench.local.key"
    if not pem.exists():
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-days", "3650", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
           # An end-entity certificate, as a real one is (openssl -x509
           # defaults to a CA certificate).
           "-addext", "basicConstraints=critical,CA:FALSE",
           "-addext", "extendedKeyUsage=serverAuth",
           "-keyout", str(key), "-out", str(pem))
        (CERTS / "bench.local.combined.pem").write_text(pem.read_text() + key.read_text())
    for f in CERTS.iterdir():
        f.chmod(0o644)  # images run as their own users


def big_file():
    path = DATA / "files/big.bin"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            for _ in range(100):
                f.write(os.urandom(1 << 20))


def start_backend():
    remove("nb-backend")
    docker_run("nb-backend", "nginx:1.29", BACKEND_CPUS,
               mounts={BENCH / "conf/backend-nginx.conf": "/etc/nginx/nginx.conf", DATA: "/data"})
    wait_http(9000)


def wait_http(port, tls=False):
    """Waits until `port` answers a GET for bench.local with 200."""
    ctx = ssl._create_unverified_context()
    for _ in range(200):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as raw:
                conn = ctx.wrap_socket(raw, server_hostname=HOST) if tls else raw
                conn.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
                if conn.recv(64).startswith(b"HTTP/1.1 200"):
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise SystemExit(f"port {port} never answered 200")


def log_lines(container) -> int:
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    return len(logs.stdout.splitlines()) + len(logs.stderr.splitlines())


# ---------------------------------------------------------------- metrics


class Cgroup:
    """The proxy container's cgroup v2 files."""

    def __init__(self, container_id: str):
        self.path = Path(f"/sys/fs/cgroup/system.slice/docker-{container_id}.scope")
        if not self.path.exists():
            raise SystemExit(f"no cgroup at {self.path}")

    def read(self, name) -> str:
        return (self.path / name).read_text()

    def cpu_usec(self) -> int:
        return int(self.read("cpu.stat").split("\n")[0].split()[1])

    def memory(self) -> int:
        return int(self.read("memory.current"))

    def stat(self) -> dict:
        return {k: int(v) for k, v in (line.split() for line in self.read("memory.stat").splitlines())}


class Sampler:
    """Peak memory.current while a run lasts."""

    def __init__(self, cgroup: Cgroup):
        self.cgroup, self.peak, self.stop = cgroup, 0, threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def loop(self):
        while not self.stop.is_set():
            self.peak = max(self.peak, self.cgroup.memory())
            time.sleep(0.05)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


def measured(cgroup: Cgroup, run) -> dict:
    """Runs `run()` and adds CPU and memory to what it returns."""
    cpu = cgroup.cpu_usec()
    with Sampler(cgroup) as sampler:
        result = run()
    stat = cgroup.stat()
    result["cpu_usec"] = cgroup.cpu_usec() - cpu
    result["memory_peak"] = sampler.peak
    result["memory_anon"] = stat.get("anon", 0)
    result["memory_sock"] = stat.get("sock", 0)
    return result


# ---------------------------------------------------------------- load


def oha(*args) -> dict:
    out = sh("docker", "run", "--rm", "--network", "host", "--cpuset-cpus", LOAD_CPUS,
             "--ulimit", "nofile=1048576:1048576", "ghcr.io/hatoo/oha:latest",
             "--no-tui", "--output-format", "json", *args)
    report = json.loads(out)
    codes = {int(k): v for k, v in report.get("statusCodeDistribution", {}).items()}
    ok = sum(n for code, n in codes.items() if 200 <= code < 300)
    failed = sum(n for code, n in codes.items() if not 200 <= code < 300)
    # A request cut off by the end of the run is not the proxy's failure.
    errors = sum(n for kind, n in report.get("errorDistribution", {}).items()
                 if kind != "aborted due to deadline")
    summary = report["summary"]
    lat = report.get("latencyPercentiles", {})
    return {
        "ok": ok,
        "ok_per_sec": ok / summary["total"] if summary.get("total") else 0,
        "non_2xx": failed,
        "errors": errors,
        "bytes_per_sec": summary.get("sizePerSec") or 0,
        "total_bytes": summary.get("totalData") or 0,
        "p50_ms": (lat.get("p50") or 0) * 1e3,
        "p99_ms": (lat.get("p99") or 0) * 1e3,
        "p999_ms": (lat.get("p99.9") or 0) * 1e3,
        "codes": codes,
    }


def tls_args(p: Proxy) -> list:
    return ["--insecure", "--connect-to", f"{HOST}:{p.tls}:127.0.0.1:{p.tls}"]


def scenario_h1(p: Proxy, cgroup: Cgroup) -> dict:
    url = f"http://127.0.0.1:{p.plain}/"
    results = {}
    for c in SWEEP:
        oha("-z", "3s", "-c", str(c), "-H", f"Host: {HOST}", url)  # warm-up
        results[f"c{c}"] = measured(cgroup, lambda: oha("-z", f"{DURATION}s", "-c", str(c), "-H", f"Host: {HOST}", url))
    # Open loop at a fixed rate, corrected for coordinated omission: the only
    # honest tail latency.
    results["rate"] = measured(cgroup, lambda: oha("-z", f"{DURATION}s", "-c", "256", "-q", str(RATE),
                                                   "--latency-correction", "-H", f"Host: {HOST}", url))
    return results


def scenario_tls(p: Proxy, cgroup: Cgroup) -> dict:
    url = f"https://{HOST}:{p.tls}/"
    oha("-z", "3s", "-c", "256", *tls_args(p), url)
    return {"c256": measured(cgroup, lambda: oha("-z", f"{DURATION}s", "-c", "256", *tls_args(p), url))}


def scenario_h2(p: Proxy, cgroup: Cgroup) -> dict:
    url = f"https://{HOST}:{p.tls}/"
    args = ["--http2", "-c", "16", "-p", "16", *tls_args(p), url]
    oha("-z", "3s", *args)
    return {"c16x16": measured(cgroup, lambda: oha("-z", f"{DURATION}s", *args))}


def scenario_handshake(p: Proxy, cgroup: Cgroup) -> dict:
    url = f"https://{HOST}:{p.tls}/"
    args = ["--disable-keepalive", "-c", "64", *tls_args(p), url]
    return {"c64": measured(cgroup, lambda: oha("-z", f"{DURATION}s", *args))}


def scenario_big(p: Proxy, cgroup: Cgroup) -> dict:
    url = f"http://127.0.0.1:{p.plain}/files/big.bin"
    return {"c8": measured(cgroup, lambda: oha("-z", f"{DURATION}s", "-c", "8", "-H", f"Host: {HOST}", url))}


def scenario_idle(p: Proxy, cgroup: Cgroup) -> dict:
    """Memory per idle keep-alive connection: IDLE connections that each made
    one request and then wait, plain and TLS."""
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    results = {}
    for kind in ("plain", "tls"):
        time.sleep(2)
        results[kind] = asyncio.run(idle_round(p, kind == "tls", IDLE, cgroup))
        time.sleep(1)
    return results


def assert_idle_connections(connections: list, phase: str) -> None:
    """Probe every idle TCP socket without consuming data or changing its mode."""
    for index, (reader, writer) in enumerate(connections):
        if writer.is_closing() or reader.at_eof():
            raise RuntimeError(f"idle connection {index} closed {phase}")
        # Data the transport already read is no longer visible to MSG_PEEK.
        if reader._buffer:
            raise RuntimeError(f"idle connection {index} has unexpected buffered data {phase}")
        transport_socket = writer.get_extra_info("socket")
        if transport_socket is None:
            raise RuntimeError(f"idle connection {index} has no socket {phase}")
        # The asyncio transport owns the fd. Borrow it only for the peek, then
        # detach so the temporary socket object cannot close the transport's fd.
        probe = socket.socket(fileno=transport_socket.fileno())
        try:
            try:
                data = probe.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
            except BlockingIOError:
                continue  # No queued data or FIN: still open at this check.
            except OSError as exc:
                raise RuntimeError(f"idle connection {index} reset {phase}") from exc
            if not data:
                raise RuntimeError(f"idle connection {index} reached EOF {phase}")
            raise RuntimeError(f"idle connection {index} has unexpected data {phase}")
        finally:
            probe.detach()


async def idle_round(p: Proxy, tls: bool, n: int, cgroup: Cgroup) -> dict:
    """Opens `n` connections, one request each, and measures the proxy's
    memory while they all sit idle. Reject a sample if any socket has closed."""
    ctx = ssl._create_unverified_context() if tls else None
    port = p.tls if tls else p.plain
    gate = asyncio.Semaphore(256)
    connections = []

    async def one():
        async with gate:
            writer = None
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(
                    "127.0.0.1", port, ssl=ctx, server_hostname=HOST if tls else None), 10)
                writer.write(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
                data = b""
                while not data.endswith(b"hello world\n"):
                    chunk = await asyncio.wait_for(reader.read(4096), 10)
                    if not chunk:
                        writer.close()
                        return
                    data += chunk
                connections.append((reader, writer))
            except (OSError, asyncio.TimeoutError, ssl.SSLError):
                if writer is not None:
                    writer.close()

    before, before_stat = cgroup.memory(), cgroup.stat()
    try:
        await asyncio.gather(*(one() for _ in range(n)))
        if len(connections) != n:
            raise RuntimeError(f"idle: only {len(connections)}/{n} requests completed")
        await asyncio.sleep(2)
        assert_idle_connections(connections, "before memory sample")
        after, stat = cgroup.memory(), cgroup.stat()
        assert_idle_connections(connections, "after memory sample")
        return {
            "connections": n,
            "bytes_per_connection": (after - before) / n,
            "anon_per_connection": (stat.get("anon", 0) - before_stat.get("anon", 0)) / n,
            "sock_per_connection": (stat.get("sock", 0) - before_stat.get("sock", 0)) / n,
            # Includes overlapping counters; do not sum all fields together.
            "memory_stat_delta": {k: v - before_stat.get(k, 0) for k, v in stat.items()},
        }
    finally:
        for _, writer in connections:
            writer.close()
        await asyncio.sleep(0.5)


SCENARIOS = {
    "h1": scenario_h1,
    "tls": scenario_tls,
    "h2": scenario_h2,
    "handshake": scenario_handshake,
    "big": scenario_big,
    "idle": scenario_idle,
}


# ---------------------------------------------------------------- driver


def run_proxy(p: Proxy, scenarios: list) -> dict:
    remove("nb-proxy")
    for host in p.mounts:
        if not Path(host).exists():
            raise SystemExit(f"{p.name}: {host} is missing (build it first)")
    mounts = {**p.mounts, CERTS: "/certs"}
    container = docker_run("nb-proxy", p.image, PROXY_CPUS, p.args, mounts, p.env, p.entrypoint)
    try:
        wait_http(p.plain)
        wait_http(p.tls, tls=True)
        cgroup = Cgroup(container)
        start_lines = log_lines("nb-proxy")
        result: dict = {"idle_memory": cgroup.memory()}
        for name in scenarios:
            print(f"   {name}", flush=True)
            result[name] = SCENARIOS[name](p, cgroup)
        # Lines printed while under load: per-request logging shows up here.
        result["log_lines"] = log_lines("nb-proxy") - start_lines
        logs = subprocess.run(["docker", "logs", "--tail", "15", "nb-proxy"], capture_output=True, text=True)
        result["log_tail"] = (logs.stdout + logs.stderr).splitlines()
        return result
    finally:
        remove("nb-proxy")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("proxies", nargs="*")
    parser.add_argument("--scenarios", default=",".join(SCENARIOS))
    args = parser.parse_args()
    table = proxies()
    names = args.proxies or list(table)
    scenarios = args.scenarios.split(",")
    for name in names + scenarios:
        if name == "caph-base" and name not in table:
            raise SystemExit("caph-base needs CAPH_BASE=<path to a caph binary>")
        if name not in table and name not in SCENARIOS:
            raise SystemExit(f"unknown proxy or scenario {name}")

    if "caph" in names:
        subprocess.run(["cargo", "zigbuild", "--release", "-q", "--target", "x86_64-unknown-linux-gnu.2.36",
                        "-p", "caph"], cwd=ROOT, check=True)
    certificates()
    big_file()
    out = BENCH / "results" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    start_backend()
    seen = {}
    try:
        for name in names:
            seen[name] = seen.get(name, 0) + 1
            label = name if seen[name] == 1 else f"{name}#{seen[name]}"
            print(f"== {label}", flush=True)
            result = run_proxy(table[name], scenarios)
            (out / f"{label}.json").write_text(json.dumps(result, indent=1))
    finally:
        remove("nb-backend", "nb-proxy")
    summary = subprocess.run([sys.executable, str(BENCH / "summarize.py"), str(out)],
                             capture_output=True, text=True, check=True).stdout
    (out / "summary.md").write_text(summary)
    print(summary)


if __name__ == "__main__":
    main()
