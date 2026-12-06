#!/usr/bin/env python3
"""Run bounded Kani proofs, retaining logs, limits and exact source hashes."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
PROOFS = [
    "quic_varint_read_all_wire_inputs",
    "quic_varint_write_read_roundtrip",
    "quic_reader_bounds_and_failure_position",
    "http_decimal_rejects_non_digits_and_matches_value",
    "http_field_character_rules",
    "hpack_integer_arbitrary_bytes_no_panic",
    "der_reader_arbitrary_bytes_no_panic",
]
EXPLORATORY = ["origin_path_canonicalization_bounded", "http_conflicting_framing_is_rejected"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=180, help="seconds per harness")
    parser.add_argument("--explore", action="store_true", help="also attempt the larger parser harnesses")
    parser.add_argument("--output", type=Path, help="new result directory; existing results are never overwritten")
    args = parser.parse_args()
    out = args.output or ROOT / "verification/results" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=False)
    sources = [ROOT / "verification/Cargo.toml", ROOT / "verification/src/lib.rs", ROOT / "verification/src/proofs.rs"]
    # Include every production Rust module referenced by the isolated crate,
    # including its submodules, not just the entry files.
    for part in ("caph-quic/src/varint.rs", "caph-http/src/h1", "caph-http/src/hpack", "caph-http/src/hpack/mod.rs", "caph-http/src/uri.rs", "caph-http/src/status.rs", "caph-codec/src/der.rs", "caph-codec/src/time.rs"):
        path = ROOT / "crates" / part
        if path.is_dir():
            sources.extend(path.rglob("*.rs"))
        else:
            sources.append(path)
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(sources))}
    version = subprocess.check_output(["cargo", "kani", "--version"], cwd=ROOT, text=True).strip()
    result = {"kani_version": version, "timeout_s": args.timeout, "source_sha256": hashes, "runs": []}
    selected = PROOFS + (EXPLORATORY if args.explore else [])
    for harness in selected:
        cmd = ["timeout", str(args.timeout) + "s", "cargo", "kani", "--manifest-path", str(ROOT / "verification/Cargo.toml"), "--harness", harness, "--output-format", "terse"]
        started = time.monotonic()
        with (out / (harness + ".log")).open("wb") as log:
            run = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        text = (out / (harness + ".log")).read_text()
        if run.returncode == 124:
            status = "timeout"
        elif run.returncode == 0 and "VERIFICATION:- SUCCESSFUL" in text:
            status = "proved"
        else:
            status = "failed_or_unsupported"
        check = re.search(r"Verification Time: ([0-9.]+)s", text)
        row = {"harness": harness, "status": status, "exit_code": run.returncode, "elapsed_s": time.monotonic() - started, "solver_s": float(check.group(1)) if check else None, "command": cmd}
        result["runs"].append(row)
        (out / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
        print(harness + ": " + status, flush=True)
    # A timeout or unsupported construct is never silently counted as a pass.
    return 0 if all(row["status"] == "proved" for row in result["runs"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
