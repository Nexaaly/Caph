"""The instruction benchmark must exit, not leak its origin thread, on setup errors."""
import subprocess
import sys
from pathlib import Path


def test_configuration_write_failure_exits_without_starting_proxy():
    bench_dir = Path(__file__).resolve().parent
    child = r'''
import errno
import tempfile
from pathlib import Path
from unittest.mock import patch
import h1_instructions

original_write = Path.write_text

def fail_config(path, *args, **kwargs):
    if path.name == 'Caphfile':
        raise OSError(errno.ENOSPC, 'injected configuration write failure')
    return original_write(path, *args, **kwargs)

with tempfile.TemporaryDirectory() as output:
    h1_instructions.OUT = Path(output)
    with patch.object(Path, 'write_text', fail_config), patch.object(
        h1_instructions.subprocess, 'Popen',
        side_effect=AssertionError('proxy must not start after failed config write')
    ):
        h1_instructions.run('/unused/proxy')
'''
    # A real child interpreter waits for non-daemon threads on exit. A leaked
    # origin thread therefore fails this bounded check, unlike an in-process
    # exception assertion that would miss the interpreter-shutdown hang.
    result = subprocess.run(
        [sys.executable, '-c', child], cwd=bench_dir,
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode != 0
    assert 'injected configuration write failure' in result.stderr
    assert '[Errno 28]' in result.stderr
    assert 'proxy must not start' not in result.stderr
    assert 'instructions_per_request=' not in result.stdout


def test_batch_modes_send_exact_request_count_and_wait_for_responses():
    import h1_instructions as h

    class Stream:
        def __init__(self):
            self.sent = []
            self.response = bytearray()

        def sendall(self, data):
            assert not self.response, 'next batch sent before responses consumed'
            self.sent.append(data)
            count = len(data) // len(h.REQUEST)
            self.response.extend((b'HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n' + h.RESPONSE) * count)

        def recv(self, size):
            # Fragment heads and bodies, not just one coalesced happy path.
            part = bytes(self.response[:7])
            del self.response[:7]
            return part

    for size in (1, 32):
        stream = Stream()
        for _ in range(3):
            h.batch(stream, size)
        assert stream.sent == [h.REQUEST * size] * 3
        assert not stream.response
    stream = Stream()
    h.batch(stream)
    assert stream.sent == [h.REQUEST * 32]


def test_drive_modes_keep_warm_and_measured_counts_and_dump_open_socket():
    from unittest.mock import patch
    import h1_instructions as h

    for size in (1, 32):
        events = []

        class Stream:
            def __enter__(self):
                events.append('open')
                return self
            def __exit__(self, *args):
                events.append('close')
            def setsockopt(self, *args):
                pass

        def control(args, **kwargs):
            events.append('zero' if '--zero' in args else 'dump')

        with patch.object(h.socket, 'create_connection', return_value=Stream()), patch.object(
            h, 'batch', side_effect=lambda stream, batch_size: events.append(batch_size)
        ), patch.object(h.subprocess, 'run', side_effect=control):
            h.drive(1, 2, size)
        zero, dump = events.index('zero'), events.index('dump')
        assert sum(events[1:zero]) == 512
        assert sum(events[zero + 1:dump]) == 4096
        assert events[dump:] == ['dump', 'close']


def test_invalid_batch_cli_fails_before_starting_proxy():
    result = subprocess.run([sys.executable, str(Path(__file__).with_name('h1_instructions.py')),
                             '--batch', '2', '/unused/proxy'], capture_output=True, text=True, timeout=5)
    assert result.returncode == 2
    assert 'invalid choice' in result.stderr
    assert 'instructions_per_request=' not in result.stdout
