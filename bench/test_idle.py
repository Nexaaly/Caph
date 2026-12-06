#!/usr/bin/env python3
"""Regression tests for survival-checked memory samples (stdlib only)."""
import asyncio
import importlib.util
from pathlib import Path
import socket
import struct
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location("bench", Path(__file__).with_name("bench.py"))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class IdleTests(unittest.IsolatedAsyncioTestCase):
    async def round(self, mode):
        peers = []
        closed = []
        async def handle(reader, writer):
            peers.append(writer)
            try:
                await reader.readuntil(b"\r\n\r\n")
                if mode != "incomplete":
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nhello world\n")
                    await writer.drain()
                if mode == "reset":
                    writer.get_extra_info("socket").setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    writer.transport.abort()
                if mode in ("early", "incomplete"):
                    writer.close()
                await reader.read()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
                closed.append(writer)
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        proxy = bench.Proxy("test", port, port, "unused")
        class Cgroup:
            calls = 0
            def memory(self):
                self.calls += 1
                if self.calls == 2 and mode == "sample-close":
                    # Close the remote TCP write half during the memory call,
                    # before asyncio can consume EOF: exercises raw MSG_PEEK.
                    peers[0].get_extra_info("socket").shutdown(socket.SHUT_WR)
                return 1000 * self.calls
            def stat(self):
                return {"anon": 100, "sock": 0}
        try:
            result = await bench.idle_round(proxy, False, 3, Cgroup())
            self.assertEqual(result["connections"], 3)
            self.assertAlmostEqual(result["bytes_per_connection"], 1000 / 3)
        finally:
            server.close()
            await server.wait_closed()
            for writer in peers:
                writer.close()
            await asyncio.sleep(0.05)
            self.assertEqual(len(closed), 3, "all clients must be cleaned up")

    async def test_open_sockets_are_sampled(self):
        await self.round("open")

    async def test_proxy_closing_early_invalidates_entire_sample(self):
        with self.assertRaisesRegex(RuntimeError, "before memory sample"):
            await self.round("early")

    async def test_proxy_reset_invalidates_sample(self):
        with self.assertRaises(RuntimeError):
            await self.round("reset")

    async def test_proxy_closing_during_sample_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "after memory sample"):
            await self.round("sample-close")

    async def test_every_first_request_must_complete(self):
        with self.assertRaisesRegex(RuntimeError, "only 0/3 requests completed"):
            await self.round("incomplete")

    async def test_probe_rejects_missing_socket_and_buffered_data(self):
        reader, writer = Mock(), Mock()
        reader.at_eof.return_value = False
        reader._buffer = b""
        writer.is_closing.return_value = False
        writer.get_extra_info.return_value = None
        reader._buffer = b"extra"
        with self.assertRaisesRegex(RuntimeError, "buffered data"):
            bench.assert_idle_connections([(reader, writer)], "test")
        reader._buffer = b""
        with self.assertRaisesRegex(RuntimeError, "no socket"):
            bench.assert_idle_connections([(reader, writer)], "test")
        for payload in (b"unexpected", b""):
            a, b = socket.socketpair()
            a.setblocking(False)
            writer.get_extra_info.return_value = a
            try:
                if payload:
                    b.sendall(payload)
                    expected = "unexpected data"
                else:
                    b.close()
                    expected = "EOF"
                with self.assertRaisesRegex(RuntimeError, expected):
                    bench.assert_idle_connections([(reader, writer)], "test")
                self.assertGreaterEqual(a.fileno(), 0, "probe must not own the fd")
            finally:
                a.close()
                b.close()


if __name__ == "__main__":
    unittest.main()
