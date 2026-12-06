#!/usr/bin/env python3
"""Run bounded Phage properties on production source and retain every verdict.

Uses a pinned Rust frontend and the sibling Phage binary. Unknown results are
incomplete, never passes. A false control requires native and solver replay.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import tomllib

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'verification/phage/properties.rs'
CASES = [
    ('quic_read', 'proved', 'All 8 byte contents; input lengths 0..8; truncation, width, 62-bit limit.'),
    ('quic_roundtrip', 'proved', 'All integer values 0..2^62-1; production writer and reader.'),
    ('quic_cursor', 'proved', 'All 8 byte contents, lengths 0..8 and all usize take lengths.'),
    ('http_field', 'proved', 'All 256 byte values; token range and CR/LF/NUL rejection.'),
    ('hpack_integer', 'proved', 'All 12 byte contents; lengths 0..12; prefixes 1..8.'),
    ('der_reader', 'proved', 'All 16 byte contents; lengths 0..16; one TLV and result bounds.'),
    ('http_decimal', 'proved', 'All 20 byte contents; lengths 0..20; digits and numerical value.'),
    ('control_quic_one_byte_false', 'counterexample', 'Deliberately false: every production encoding has one byte.'),
]
EXPLORE = [
    ('http_conflicting_framing', None, 'Content-Length and chunked Transfer-Encoding; both orders; digits 0..9.'),
    ('origin_path', None, 'Origin paths of length 1..12; arbitrary bytes except query marker; containment and dangerous escapes.'),
]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def run(command, cwd, logfile, timeout):
    start = time.monotonic()
    process = subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        output, _ = process.communicate(timeout=timeout)
        code = process.returncode
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            output, _ = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            output, _ = process.communicate(timeout=5)
        code = None
        output += '\nrunner timeout: unknown/incomplete; no proof claim\n'
    logfile.write_text(output)
    return code, output, time.monotonic() - start


def validate_report(report_path, binary, function, code):
    report = json.loads(report_path.read_text())
    if report.get('schema') != 4 or report.get('engine') != 'llvm':
        raise ValueError('unexpected report schema or engine')
    if report.get('source') != str(SOURCE) or report.get('function') != function:
        raise ValueError('report source/function mismatch')
    if {0: 'proved', 1: 'counterexample', 2: 'unknown'}.get(code) != report.get('status'):
        raise ValueError('exit and verdict disagree')
    paths = set()
    for item in report.get('fingerprints', []):
        original = Path(item['path'])
        if not original.is_absolute() or original in paths or digest(original) != item['sha256']:
            raise ValueError('missing, changed or duplicate source fingerprint')
        paths.add(original)
        if original.suffix == '.rs':
            snapshot = report_path.parent / 'sources' / original.relative_to('/')
            if digest(snapshot) != item['sha256']:
                raise ValueError('source snapshot mismatch')
    if SOURCE not in paths or binary not in paths:
        raise ValueError('report lacks property/verifier fingerprints')
    if digest(report_path.parent / 'artifact.ll') != report.get('artifactSha256'):
        raise ValueError('LLVM artifact fingerprint mismatch')
    if report.get('status') == 'proved' and not report.get('completedPaths'):
        raise ValueError('no completed paths')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT.parent / 'Phage/target/release/phage')
    parser.add_argument('--toolchain', default='1.94.1')
    parser.add_argument('--explore', action='store_true')
    parser.add_argument('--caseTimeout', type=int, default=120)
    parser.add_argument('--blockVisits', type=int, default=32)
    parser.add_argument('--cases', nargs='+', choices=[r[0] for r in CASES + EXPLORE])
    args = parser.parse_args()
    binary = args.binary.resolve()
    out = ROOT / 'verification/phage/results' / str(time.time_ns())
    out.mkdir(parents=True)
    prefix = ['rustup', 'run', args.toolchain]
    limits = ['--blockVisits', str(args.blockVisits), '--maxStates', '10000', '--queryTimeout', '15000']
    (out / 'runner.py').write_bytes(Path(__file__).read_bytes())
    metadata = {
        'started_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'version': tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version'],
        'workspace_revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'workspace_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True)),
        'verifier_binary': str(binary), 'verifier_sha256': digest(binary),
        'property_sha256': digest(SOURCE), 'runner_sha256': digest(Path(__file__)),
        'runner_snapshot': str(out / 'runner.py'),
        'rustc': subprocess.check_output(prefix + ['rustc', '-vV'], text=True),
        'z3': subprocess.check_output(['z3', '--version'], text=True).strip(),
        'limits': limits, 'case_timeout_seconds': args.caseTimeout,
        'scope': 'Bounded sequential x86_64 LLVM properties over included production source; not ARM, async, concurrency, OS calls, TLS or the entire server.',
    }
    save(out / 'metadata.json', metadata)
    results = []
    print('evidence: ' + str(out), flush=True)
    cases = ([r for r in CASES + EXPLORE if r[0] in args.cases] if args.cases
             else CASES + (EXPLORE if args.explore else []))
    for function, expected, domain in cases:
        command = prefix + [str(binary), 'check', str(SOURCE), '--function', function] + limits
        code, output, elapsed = run(command, out, out / (function + '.log'),
                                    args.caseTimeout if expected else min(args.caseTimeout, 60))
        entry = {'function': function, 'domain': domain, 'expected': expected,
                 'exit_code': code, 'wall_seconds': elapsed, 'status': 'unknown', 'validated': False}
        try:
            reports = [line[8:].strip() for line in output.splitlines() if line.startswith('report: ')]
            if len(reports) != 1:
                raise ValueError('no complete report; runner timeout or analysis failure')
            report_path = (out / reports[0]).resolve()
            report = validate_report(report_path, binary, function, code)
            entry.update({'status': report['status'], 'detail': report.get('detail'),
                          'report': str(report_path), 'assumptions': report.get('assumptions'),
                          'completed_paths': report.get('completedPaths'), 'validated': True})
            if report['status'] == 'counterexample':
                artifact = report_path.parent
                # The captured property is a module in the generated replay,
                # while the included production files refer to crate::time
                # and crate::status. Re-export those same captured modules at
                # the replay crate root; keep the original replay unchanged.
                replay_text = (artifact / 'replay.rs').read_text()
                if 'mod property;' not in replay_text:
                    raise ValueError('unexpected replay module structure')
                replay_source = artifact / 'replay-native.rs'
                replay_source.write_text(replay_text.replace(
                    'mod property;', 'mod property;\npub use property::{status, time};', 1))
                entry['native_adapter_sha256'] = digest(replay_source)
                build, _, _ = run(prefix + ['rustc', '--edition=2024', '-C', 'opt-level=1',
                                            '-C', 'overflow-checks=yes', str(replay_source),
                                            '-o', str(artifact / 'replay-native')], out,
                                   out / (function + '-replay-build.log'), 30)
                if build != 0:
                    raise ValueError('native replay failed to compile')
                native, text, _ = run([str(artifact / 'replay-native')], out,
                                      out / (function + '-native.log'), 30)
                entry['native_replay_confirmed'] = native == 0 and any(
                    x in text.splitlines() for x in ['confirmed: property returned false', 'confirmed: Rust panicked'])
                smt, text, _ = run(['z3', str(artifact / 'counterexample.smt2')], out,
                                   out / (function + '-solver.log'), 30)
                verdicts = [x.strip() for x in text.splitlines() if x.strip() in ['sat', 'unsat', 'unknown']]
                entry['solver_replay_confirmed'] = smt == 0 and verdicts == ['sat'] and 'error' not in text.lower()
                if not entry['native_replay_confirmed'] or not entry['solver_replay_confirmed']:
                    raise ValueError('counterexample replay was not confirmed')
        except (OSError, ValueError, KeyError, TypeError) as exc:
            entry['validation_error'] = str(exc)
            entry['validated'] = False
        entry['expected_outcome'] = (entry['validated'] and expected is not None
                                     and entry['status'] == expected)
        results.append(entry)
        save(out / 'RESULT.json', {'metadata': metadata, 'results': results})
        print(function + ': ' + entry['status'] + ', ' + str(round(elapsed, 3)) + 's'
              + (', ' + entry['validation_error'] if 'validation_error' in entry else '')
              + (', ' + str(entry.get('detail')) if entry['status'] == 'unknown' else ''), flush=True)
    required_ok = all(r['expected_outcome'] for r in results if r['expected'] is not None)
    summary = {'metadata': metadata, 'results': results, 'required_checks_passed': required_ok,
               'optional_incomplete': [r['function'] for r in results if r['expected'] is None and r['status'] == 'unknown']}
    save(out / 'RESULT.json', summary)
    print('required_checks_passed: ' + str(required_ok), flush=True)
    return 0 if required_ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
