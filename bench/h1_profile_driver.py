#!/usr/bin/env python3
"""Origin and warmed client for the native CPU profile tool; stdlib only.
Fixed loopback ports are supplied in the matching saved Caphfile.
"""
import argparse
import socket
import threading
import time
from pathlib import Path
from h1_instructions import drive, RESPONSE

parser = argparse.ArgumentParser()
parser.add_argument('--batch', type=int, choices=(1, 32), default=32)
options = parser.parse_args()

origin = socket.socket()
origin.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
origin.bind(('127.0.0.1', 19090))
origin.listen()
origin.settimeout(1)
stop = threading.Event()

def serve():
    while not stop.is_set():
        try:
            conn, _ = origin.accept()
        except socket.timeout:
            continue
        with conn:
            conn.settimeout(1)
            data = bytearray()
            while not stop.is_set():
                try:
                    part = conn.recv(8192)
                except socket.timeout:
                    continue
                if not part:
                    break
                data.extend(part)
                while b'\r\n\r\n' in data:
                    del data[:data.index(b'\r\n\r\n') + 4]
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n' + RESPONSE)

thread = threading.Thread(target=serve)
thread.start()
try:
    matches = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = (entry / 'cmdline').read_bytes().split(b'\0')
        except (OSError, ProcessLookupError):
            continue
        if any(b'native.Caphfile' in arg for arg in args) and any(b'callgrind' in arg for arg in args) and any(b'caph' in arg and b'--' not in arg for arg in args):
            matches.append(int(entry.name))
    assert len(matches) == 1, matches
    drive(18080, matches[0], options.batch)
finally:
    stop.set()
    thread.join(timeout=3)
    origin.close()
