#!/usr/bin/env python3
"""Turns bench.py results (one JSON file per proxy run) into Markdown tables:
one per scenario, with throughput, errors, CPU per request and memory side by
side, so speed is never shown without what it cost."""

import json
import sys
from pathlib import Path

MiB = 1 << 20


def load(out: Path) -> dict:
    return {f.stem: json.loads(f.read_text()) for f in sorted(out.glob("*.json"))}


def cpu_per_request(run: dict) -> str:
    return f"{run['cpu_usec'] / run['ok']:.1f}" if run.get("ok") else "-"


def errors(run: dict) -> str:
    bad = run.get("non_2xx", 0) + run.get("errors", 0)
    return str(bad) if bad else "0"


def table(title: str, header: list, rows: list):
    print(f"\n### {title}\n")
    print("| " + " | ".join(header) + " |")
    print("| " + " | ".join(["---"] + ["---:"] * (len(header) - 1)) + " |")
    for row in rows:
        print("| " + " | ".join(row) + " |")


def main():
    results = load(Path(sys.argv[1]))
    names = list(results)

    def rows_for(scenario, key, cells):
        rows = []
        for name in names:
            run = results[name].get(scenario, {}).get(key)
            if run:
                rows.append([name, *cells(run)])
        rows.sort(key=lambda r: -float(r[1].replace(",", "") or 0))
        return rows

    load_cells = lambda run: [
        f"{run['ok_per_sec']:,.0f}",
        errors(run),
        cpu_per_request(run),
        f"{run['memory_peak'] / MiB:.1f}",
        f"{run['memory_anon'] / MiB:.1f}",
    ]
    load_header = ["proxy", "2xx req/s", "errors", "CPU µs/req", "peak MiB", "anon MiB"]

    sweep = sorted({k for r in results.values() for k in r.get("h1", {}) if k.startswith("c")},
                   key=lambda k: int(k[1:]))
    for key in sweep:
        table(f"HTTP/1.1 plaintext, {key[1:]} connections (closed loop)", load_header,
              rows_for("h1", key, load_cells))
    rows = []
    for name in names:
        run = results[name].get("h1", {}).get("rate")
        if run:
            rows.append([name, f"{run['ok_per_sec']:,.0f}", f"{run['p50_ms']:.2f}", f"{run['p99_ms']:.2f}",
                         f"{run['p999_ms']:.2f}", errors(run), cpu_per_request(run)])
    rows.sort(key=lambda r: float(r[3]))
    if rows:
        table("HTTP/1.1 at a fixed rate (open loop, latency-corrected)",
              ["proxy", "2xx req/s", "p50 ms", "p99 ms", "p99.9 ms", "errors", "CPU µs/req"], rows)
    for scenario, key, title in [
        ("tls", "c256", "HTTPS, HTTP/1.1 keep-alive, 256 connections"),
        ("h2", "c16x16", "HTTPS, HTTP/2, 16 connections x 16 streams"),
        ("handshake", "c64", "New TLS connections (one request each), 64 at a time"),
    ]:
        rows = rows_for(scenario, key, load_cells)
        if rows:
            table(title, load_header, rows)
    rows = []
    for name in names:
        run = results[name].get("big", {}).get("c8")
        if run:
            gib = run.get("total_bytes", 0) / (1 << 30)
            rows.append([name, f"{run['bytes_per_sec'] / MiB:,.0f}", errors(run),
                         f"{run['cpu_usec'] / 1e3 / gib:,.0f}" if gib else "-",
                         f"{run['memory_peak'] / MiB:.1f}"])
    rows.sort(key=lambda r: -float(r[1].replace(",", "")))
    if rows:
        table("100 MiB file through the proxy, 8 at a time",
              ["proxy", "MiB/s", "errors", "CPU ms per GiB", "peak MiB"], rows)
    rows = []
    for name in names:
        idle = results[name].get("idle")
        if idle:
            rows.append([name] + [
                f"{idle[k]['bytes_per_connection'] / 1024:.1f} ({idle[k]['connections']:,})" for k in ("plain", "tls")
            ] + [f"{results[name]['idle_memory'] / MiB:.1f}"])
    rows.sort(key=lambda r: float(r[1].split()[0]))
    if rows:
        table("Memory per idle keep-alive connection (KiB, connections held)",
              ["proxy", "plain", "TLS", "idle process MiB"], rows)
    print("\nLog lines printed under load (must be ~0 for a fair run): " + ", ".join(
        f"{name} {results[name].get('log_lines', '?')}" for name in names))


if __name__ == "__main__":
    main()
