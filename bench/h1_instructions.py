#!/usr/bin/env python3
"""Warmed Callgrind H1 control. stdlib only; not a native throughput test.

run BINARY: start an ordinary proxy under Callgrind on one allowed CPU.
Warm 512 proxy requests (default batches of 32; --batch 1 is sequential), zero counters, complete 4096 more, dump
while the original client stays open. Report Ir/request, excluding startup,
connection setup and shutdown. Raw profiles, configuration and binary hash
are retained under bench/results/round3-evidence/instructions/.

drive PORT PID: the same client for the native profile server workflow.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'bench/results/round3-evidence/instructions'
REQUEST = b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'
RESPONSE = b'hello world\n'


def batch(stream, batch_size=32):
    stream.sendall(REQUEST * batch_size)
    data = bytearray()
    for _ in range(batch_size):
        while b'\r\n\r\n' not in data:
            part = stream.recv(8192)
            if not part:
                raise RuntimeError('premature EOF in response head')
            data.extend(part)
        end = data.index(b'\r\n\r\n') + 4
        head = bytes(data[:end])
        assert head.startswith(b'HTTP/1.1 200 '), head
        assert b'content-length: 12\r\n' in head.lower(), head
        while len(data) < end + 12:
            part = stream.recv(8192)
            if not part:
                raise RuntimeError('premature EOF in response body')
            data.extend(part)
        assert bytes(data[end:end + 12]) == RESPONSE
        del data[:end + 12]
    assert not data, 'extra response bytes'


def drive(port, pid, batch_size=32):
    if batch_size not in (1, 32):
        raise ValueError("batch must be 1 or 32")
    with socket.create_connection(('127.0.0.1', port), timeout=30) as stream:
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for _ in range(512 // batch_size):
            batch(stream, batch_size)
        subprocess.run(['callgrind_control', '--zero', str(pid)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(4096 // batch_size):
            batch(stream, batch_size)
        # Dump before closing: no connection teardown is counted.
        subprocess.run(['callgrind_control', '--dump=warmed-4096', str(pid)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print('SNAPSHOT completed=4096', flush=True)


def run(binary, batch_size=32):
    if batch_size not in (1, 32):
        raise ValueError("batch must be 1 or 32")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='h1-ir-', dir=OUT) as temp:
        temp = Path(temp)
        origin = socket.socket()
        origin.bind(('127.0.0.1', 0))
        origin.listen()
        origin.settimeout(1)
        origin_port = origin.getsockname()[1]
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        stopped = threading.Event()
        def upstream():
            while not stopped.is_set():
                try:
                    conn, _ = origin.accept()
                except socket.timeout:
                    continue
                with conn:
                    conn.settimeout(1)
                    data = bytearray()
                    while not stopped.is_set():
                        try:
                            part = conn.recv(8192)
                        except socket.timeout:
                            continue
                        if not part:
                            break
                        data.extend(part)
                        while b'\r\n\r\n' in data:
                            end = data.index(b'\r\n\r\n') + 4
                            del data[:end]
                            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n' + RESPONSE)
        thread = threading.Thread(target=upstream)
        process = None
        thread.start()
        try:
            # Setup failures must stop the non-daemon origin thread too.
            config = temp / 'Caphfile'
            config.write_text(f'{{\n admin {temp}/admin.sock\n access_log off\n max_connections_per_ip off\n}}\nhttp://localhost:{port} {{\n proxy 127.0.0.1:{origin_port}\n}}\n')
            stamp = f'{Path(binary).name}-{time.time_ns()}'
            profile = OUT / f'{stamp}.callgrind'
            log = OUT / f'{stamp}.log'
            cpu = min(os.sched_getaffinity(0))
            args = ['taskset', '-c', str(cpu), 'valgrind', '--tool=callgrind',
                    '--collect-jumps=no', f'--callgrind-out-file={profile}',
                    binary, 'run', '--config', str(config)]
            with log.open('w') as output:
                process = subprocess.Popen(args, stdout=output, stderr=output,
                                           env={**os.environ, 'CAPH_LOG': 'error'})
                deadline = time.monotonic() + 60
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(log.read_text())
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=.2):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError('proxy startup timeout')
                        time.sleep(.05)
                drive(port, process.pid, batch_size)
                dumps = list(OUT.glob(profile.name + '.*'))
                assert len(dumps) == 1, dumps
                text = dumps[0].read_text()
                total = sum(int(line.split(':', 1)[1].strip().split()[0])
                            for line in text.splitlines() if line.startswith('summary:'))
                assert total > 0
                record = {'binary': str(Path(binary).resolve()),
                          'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                          'requests': 4096, 'warm_requests': 512, 'batch': batch_size, 'cpu': cpu,
                          'instructions': total, 'instructions_per_request': total / 4096,
                          'profile': str(dumps[0]), 'config': config.read_text(), 'command': args}
                (OUT / f'{stamp}.json').write_text(json.dumps(record, indent=2))
                print(f'instructions_per_request={total / 4096:.6f}')
        finally:
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            stopped.set()
            thread.join(timeout=3)
            origin.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch', type=int, choices=(1, 32), default=32)
    parser.add_argument('binary_or_drive')
    parser.add_argument('port', nargs='?', type=int)
    parser.add_argument('pid', nargs='?', type=int)
    args = parser.parse_args()
    if args.binary_or_drive == 'drive':
        if args.port is None or args.pid is None:
            parser.error('drive requires PORT PID')
        drive(args.port, args.pid, args.batch)
    else:
        if args.port is not None or args.pid is not None:
            parser.error('unexpected PORT PID for binary')
        run(str(Path(args.binary_or_drive).resolve()), args.batch)
