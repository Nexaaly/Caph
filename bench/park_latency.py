#!/usr/bin/env python3
"""Profiling-only HTTP/1 park attribution. Stdlib, fixed persistent connection pool.

Do not use until main authorizes load. This is NOT oha: compare its scheduling
lag before interpreting latency. All runs need identical settings and feature.
A fresh server/stdout file per run avoids exhausting the first-4096 sample cap.
Only plain HTTP, strict Content-Length, no chunking/redirects are supported.
"""
import argparse
import asyncio
from collections import Counter
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import time
from urllib.parse import urlsplit


def parse_profile(text):
    parks, starts, counts = {}, {}, {}
    for line in text.splitlines():
        if not line.startswith("idle-latency "):
            continue
        fields = dict(item.split("=", 1) for item in line.split()[1:] if "=" in item)
        registry = fields["registry"]
        if 'peer' in fields:
            host, port = fields['peer'].rsplit(':', 1)
            address = ipaddress.ip_address(host.strip('[]'))
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            fields['peer'] = f'{address}:{port}'
        if fields["event"] == "counts":
            counts[registry] = fields
        else:
            key = (registry, fields["id"])
            (parks if fields["event"] == "park" else starts)[key] = fields
    return parks, starts, counts


def attribution(text, peers):
    parks, starts, counts = parse_profile(text)
    selected = [r for r in starts.values() if r["peer"] in peers and r.get("kind") == "data"]
    woke = {r["peer"] for r in selected}
    park_counts = Counter(registry for registry, _ in parks)
    start_counts = Counter(registry for registry, _ in starts)
    data_start_counts = Counter(registry for (registry, _), row in starts.items()
                                if row.get('kind') == 'data')
    detail_registries = set(park_counts) | set(start_counts)
    # Global totals can hide missing registries or offsetting count mismatches.
    # Require a summary for every detail registry and exact counts in each one.
    complete = (bool(counts) and detail_registries <= counts.keys()
                and starts.keys() <= parks.keys()
                and all(0 <= int(r['parks']) <= int(r['limit'])
                        and int(r['parks']) == park_counts[registry]
                        and int(r['starts']) == start_counts[registry]
                        # Data-ready sockets may close before spawn/first poll.
                        # Missing wake attribution keeps fractions conservative.
                        and 'data_wakes' in r
                        and int(r['data_wakes']) == data_start_counts[registry]
                        for registry, r in counts.items()))
    n = len(peers)
    durations = {"park_residence_ns": [], "wake_to_spawn_ns": [], "spawn_to_start_ns": []}
    for r in selected:
        p, w, s, t = [int(r[k + "_ns"]) for k in ("park", "wake", "spawn", "start")]
        if not p <= w <= s <= t:
            raise ValueError("non-monotonic server timestamps")
        for k, v in zip(durations, (w-p, s-w, t-s)):
            durations[k].append(v)
    return {"connections": n, "sampled_data_wake_connections": len(woke),
            "park_confirmed_connections": len({r["peer"] for r in parks.values()} & peers),
            "fraction_lower": len(woke)/n if n else None,
            "fraction_upper": (len(woke)/n if complete else 1.0) if n else None,
            "detail_complete": complete, "sampled_data_wakes": len(selected),
            "durations": {k: percentiles(v) for k, v in durations.items()},
            "unmatched_park_records": len(parks.keys() - starts.keys())}


def percentiles(values):
    if not values:
        return {"n": 0}
    values = sorted(values)
    return {"n": len(values), **{name: values[min(len(values)-1, math.ceil(q*len(values))-1)]
            for name, q in (("p50", .5), ("p99", .99), ("p999", .999))}, "max": values[-1]}


def host_activity():
    data = {"monotonic_ns": time.monotonic_ns(), "wall_ns": time.time_ns(),
            "affinity": sorted(os.sched_getaffinity(0)), "logical_cpus": os.cpu_count()}
    for name in ("stat", "loadavg", "vmstat", "meminfo", "pressure/cpu", "pressure/memory", "pressure/io"):
        try:
            data[name] = Path("/proc", name).read_text()
        except OSError as e:
            data[name] = str(e)
    processes = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            processes.append({"pid": int(entry.name), "stat": (entry/'stat').read_text(),
                              "cmdline": (entry/'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace')[:512]})
        except OSError:
            pass
    data['processes'] = processes
    return data


async def response(reader, expected):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head[:-4].split(b"\r\n")
    if len(lines[0].split()) < 2 or lines[0].split()[0] != b"HTTP/1.1" or lines[0].split()[1] != b"200":
        raise ValueError(f"unexpected status: {lines[0]!r}")
    fields = {}
    for line in lines[1:]:
        if b":" not in line or line[:1] in (b" ", b"\t"):
            raise ValueError("malformed header")
        key, value = line.split(b":", 1)
        key = key.lower()
        if key in fields:
            raise ValueError("duplicate header")
        fields[key] = value.strip()
    if b"transfer-encoding" in fields or b"content-length" not in fields:
        raise ValueError("requires unambiguous Content-Length")
    size = fields[b"content-length"]
    if not size.isdigit() or int(size) != len(expected):
        raise ValueError("wrong response length")
    if await reader.readexactly(int(size)) != expected:
        raise ValueError("wrong response body")
    if fields.get(b"connection", b"").lower() == b"close":
        raise ValueError("server disabled keep-alive")


class Connection:
    async def open(self, host, port):
        self.reader, self.writer = await asyncio.open_connection(host, port)
        self.writer.get_extra_info('socket').setsockopt(__import__('socket').IPPROTO_TCP, __import__('socket').TCP_NODELAY, 1)
        addr = self.writer.get_extra_info('sockname')
        self.peer = f"{addr[0]}:{addr[1]}"
        return self

    async def request(self, request, expected, timeout):
        self.writer.write(request)
        await self.writer.drain()
        await asyncio.wait_for(response(self.reader, expected), timeout)

    async def close(self):
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except OSError:
            pass


def profile_text(path, offset):
    with path.open() as f:
        f.seek(offset)
        return f.read()


async def confirm_parks(path, offset, peers, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        parks, _, _ = parse_profile(profile_text(path, offset))
        if peers <= {r['peer'] for r in parks.values()}:
            return
        await asyncio.sleep(.05)
    raise RuntimeError("probe parks not confirmed in stdout (sample exhausted, no feature, or wrong log)")


async def fixed_rate(connections, request, expected, rate, duration, timeout, queue_limit):
    queue = asyncio.Queue(maxsize=queue_limit)
    ok, errors, dropped = 0, Counter(), 0
    latency, lag = [], []
    async def worker(conn):
        nonlocal ok
        broken = False
        while True:
            scheduled = await queue.get()
            if scheduled is None:
                return
            if broken:
                errors['connection unusable after prior error'] += 1
                continue
            lag.append((time.monotonic() - scheduled)*1e9)
            try:
                await conn.request(request, expected, timeout)
                ok += 1
                latency.append((time.monotonic() - scheduled)*1e9)
            except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError) as e:
                errors[type(e).__name__ + ': ' + str(e)] += 1
                broken = True  # no retries/reconnects to hide failures or change denominator
    tasks = [asyncio.create_task(worker(c)) for c in connections]
    start = time.monotonic()
    total = int(rate*duration)
    try:
        for i in range(total):
            at = start + i/rate
            if at > time.monotonic():
                await asyncio.sleep(at-time.monotonic())
            try:
                queue.put_nowait(at)
            except asyncio.QueueFull:
                dropped += 1
        for _ in tasks:
            await queue.put(None)
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return {'offered': total, 'ok': ok, 'errors': dict(errors), 'dropped': dropped,
            'rate': rate, 'duration_s': duration, 'actual_elapsed_s': time.monotonic()-start,
            'schedule_lag_ns': percentiles(lag), 'corrected_response_ns': percentiles(latency),
            'valid': not errors and not dropped and ok == total}


async def run(args):
    url = urlsplit(args.url)
    if url.scheme != 'http' or not url.hostname or url.username or url.fragment:
        raise ValueError('requires plain HTTP URL without credentials/fragment')
    request = f"GET {url.path or '/'}{'?' + url.query if url.query else ''} HTTP/1.1\r\nHost: {args.host}\r\n\r\n".encode()
    expected = args.body_file.read_bytes()
    offset = args.profile_log.stat().st_size
    connections, probes = [], []
    record = {'args': {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
              'expected_sha256': hashlib.sha256(expected).hexdigest(), 'source': 'bench/park_latency.py',
              'host': [], 'limitations': ['Python driver is not oha; inspect scheduling lag and dropped arrivals.',
              'Wake is user-space epoll observation, not packet arrival. Residence includes pre-observation delay.',
              'First 4096 parks per registry are sampled, not random. Fractions become bounds after cap.',
              'EOF/error wakes are excluded from data-wake attribution. Requests are not unique connections.',
              'stdout/sidecar/peek add profile-only overhead; use identical instrumentation for A/B/A.']}
    stop = asyncio.Event()
    async def sample():
        while not stop.is_set():
            record['host'].append(await asyncio.to_thread(host_activity))
            try:
                await asyncio.wait_for(stop.wait(), .5)
            except TimeoutError:
                pass
    sampler = asyncio.create_task(sample())
    try:
        for _ in range(args.probes):
            c = await Connection().open(url.hostname, url.port or 80)
            probes.append(c)
            await c.request(request, expected, args.timeout)
        peers = {c.peer for c in probes}
        await asyncio.sleep(args.park_ms/1000)
        if peers:
            await confirm_parks(args.profile_log, offset, peers, args.timeout + 3)
        for _ in range(args.connections):
            c = await Connection().open(url.hostname, url.port or 80)
            connections.append(c)
            await c.request(request, expected, args.timeout)
        async def probe_wakes():
            await asyncio.sleep(min(.25, args.duration/2))
            rows = []
            for c in probes:
                start = time.monotonic_ns()
                await c.request(request, expected, args.timeout)
                rows.append({'peer': c.peer, 'response_ns': time.monotonic_ns()-start})
            return rows
        rate_task = asyncio.create_task(fixed_rate(connections, request, expected, args.rate, args.duration, args.timeout, args.queue_limit))
        probe_task = asyncio.create_task(probe_wakes())
        try:
            rate_result, probe_result = await asyncio.gather(rate_task, probe_task)
        finally:
            for task in (rate_task, probe_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(rate_task, probe_task, return_exceptions=True)
        record['rate'] = rate_result
        record['probe_responses'] = probe_result
        await asyncio.sleep(2.2)  # allow bounded stdout summaries to flush before attribution
        text = profile_text(args.profile_log, offset)
        record['fixed_connections'] = attribution(text, {c.peer for c in connections})
        record['parked_probes'] = attribution(text, peers)
        record['profile_rows'] = text
        record['valid'] = rate_result['valid'] and record['parked_probes']['sampled_data_wake_connections'] == len(probes)
    except Exception as e:
        record['valid'] = False
        record['fatal'] = type(e).__name__ + ': ' + str(e)
    finally:
        for c in connections + probes:
            await c.close()
        stop.set()
        await sampler
        record['host'].append(host_activity())
        args.output.write_text(json.dumps(record, indent=2) + '\n')
    return record['valid']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--url', required=True)
    p.add_argument('--host', default='bench.local')
    p.add_argument('--body-file', type=Path, required=True)
    p.add_argument('--profile-log', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--rate', type=int, default=40000, help='requests/sec, not new connections/sec')
    p.add_argument('--duration', type=float, default=10)
    p.add_argument('--connections', type=int, default=256)
    p.add_argument('--probes', type=int, default=16)
    p.add_argument('--park-ms', type=int, default=100)
    p.add_argument('--timeout', type=float, default=3)
    p.add_argument('--queue-limit', type=int, default=4096)
    p.add_argument('--load-approved', action='store_true', help='main has authorized running this load')
    args = p.parse_args()
    if not args.load_approved:
        p.error('load is gated: obtain main permission, then pass --load-approved')
    if min(args.rate, args.duration, args.connections, args.timeout, args.queue_limit) <= 0 or args.probes < 0 or args.park_ms < 0:
        p.error('positive rate/duration/connections/timeout/queue limit required')
    raise SystemExit(0 if asyncio.run(run(args)) else 1)


if __name__ == '__main__':
    main()
