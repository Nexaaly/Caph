#!/usr/bin/env python3
"""Round-three controlled discovery. Uses the committed survival-checked idle_round.
Not a throughput benchmark. Capture raw logs, memory.stat, smaps and binary hashes.
Run from this worktree, with no other bench job using nb-proxy/nb-backend.
"""
import asyncio
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
import bench

OUT = bench.BENCH / 'results' / time.strftime('discovery-%Y%m%d-%H%M%S')
MODES = {
    'ordinary': ('/tmp/caph-idle-ordinary-r3', {}),
    'new-profile': ('/tmp/caph-idle-compact-profile-r3', {}),
    '250': ('/tmp/caph-idle-profile-r3', {}),
    '0': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_BURST_MS': '0'}),
    '2': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_BURST_MS': '2'}),
    '10': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_BURST_MS': '10'}),
    'trim250': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_TRIM_AT': '12'}),
    'trim0': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_BURST_MS': '0', 'CAPH_PROFILE_TRIM_AT': '12'}),
    'arena250': ('/tmp/caph-idle-profile-r3', {'MALLOC_ARENA_MAX': '1'}),
    'arena0': ('/tmp/caph-idle-profile-r3', {'MALLOC_ARENA_MAX': '1', 'CAPH_PROFILE_BURST_MS': '0'}),
    'nopool250': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_NO_POOL': '1'}),
    'nopool0': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_NO_POOL': '1', 'CAPH_PROFILE_BURST_MS': '0'}),
    'shrink250': ('/tmp/caph-idle-profile-r3', {'CAPH_PROFILE_SHRINK': '1'}),
}


def logs():
    r = subprocess.run(['docker', 'logs', 'nb-proxy'], capture_output=True, text=True, check=True)
    return r.stdout + r.stderr


def observe(cgroup, pid):
    def content(name):
        return bench.sh('docker', 'exec', 'nb-proxy', 'cat', f'/proc/1/{name}')
    return {'memory': cgroup.memory(), 'stat': cgroup.stat(),
            'smaps_rollup': content('smaps_rollup'), 'status': content('status'),
            'logs': logs(), 'cpu_usec': cgroup.cpu_usec()}


def main():
    modes = sys.argv[1:] or ['ordinary', '250', '0', 'trim250', 'arena250', 'nopool250', 'shrink250', 'nginx']
    n = bench.IDLE
    OUT.mkdir(parents=True)
    (OUT / 'state.txt').write_text(bench.sh('git', 'rev-parse', 'HEAD') + bench.sh('git', 'diff') + '\n' + Path('crates/caph/src/idle_profile.rs').read_text())
    bench.certificates()
    bench.big_file()
    bench.start_backend()
    try:
        for index, mode in enumerate(modes):
            p = bench.proxies()['nginx' if mode == 'nginx' else 'caph']
            env = {}
            digest = None
            if mode != 'nginx':
                binary, env = MODES[mode]
                env = {**env, 'CAPH_IDLE_PROFILE': '1'} if mode != 'ordinary' else env
                p.mounts = {Path(binary): '/usr/local/bin/caph', bench.BENCH / 'conf/Caphfile': '/etc/caph/Caphfile'}
                digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
                p.env.update(env)
            bench.remove('nb-proxy')
            start = time.monotonic()
            container = bench.docker_run('nb-proxy', p.image, bench.PROXY_CPUS, p.args,
                {**p.mounts, bench.CERTS: '/certs'}, p.env, p.entrypoint)
            try:
                bench.wait_http(p.plain)
                bench.wait_http(p.tls, tls=True)
                pid = int(bench.sh('docker', 'inspect', '-f', '{{.State.Pid}}', 'nb-proxy'))
                real = bench.Cgroup(container)
                time.sleep(max(0, 5 - (time.monotonic() - start)))
                samples = []
                class Sample:
                    def memory(self):
                        if samples:
                            # Hold all clients until the named trim point and a
                            # subsequent quiet profile snapshot. No sampling during opening.
                            time.sleep(max(0, 15 - (time.monotonic() - start)))
                        point = observe(real, pid)
                        samples.append(point)
                        return point['memory']
                    def stat(self):
                        return samples[-1]['stat']
                result = asyncio.run(bench.idle_round(p, False, n, Sample()))
                after_close = observe(real, pid)
                record = {'mode': mode, 'n': n, 'env': p.env, 'binary_sha256': digest,
                    'image': p.image, 'result': result, 'before': samples[0], 'loaded': samples[1],
                    'after_close': after_close}
                (OUT / f'{index:02}-{mode}.json').write_text(json.dumps(record, indent=1))
                print(mode, n, json.dumps(result), flush=True)
            finally:
                bench.remove('nb-proxy')
    finally:
        bench.remove('nb-proxy', 'nb-backend')
    print(OUT, flush=True)

if __name__ == '__main__':
    main()
