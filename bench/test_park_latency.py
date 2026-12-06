#!/usr/bin/env python3
"""Small local checks only; never starts the proxy or large load."""
import asyncio
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('park_latency', Path(__file__).with_name('park_latency.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def profile(peer='127.0.0.1:7', cap=False, kind='data'):
    return (f'idle-latency event=park registry=x id=1 peer={peer} park_ns=10\n'
            f'idle-latency event=start registry=x id=1 peer={peer} park_ns=10 wake_ns=1010 spawn_ns=1020 start_ns=1050 kind={kind}\n'
            f'idle-latency event=counts registry=x parks={4097 if cap else 1} wakes=1 spawns=1 starts=1 limit=4096 data_wakes={1 if kind == "data" else 0}\n')


class AttributionTests(unittest.TestCase):
    def test_durations_are_distinct_and_connections_not_requests(self):
        text = (profile() + profile().replace('id=1', 'id=2')).replace('parks=1 wakes=1 spawns=1 starts=1', 'parks=2 wakes=2 spawns=2 starts=2').replace('data_wakes=1', 'data_wakes=2')
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertEqual(result['sampled_data_wakes'], 2)
        self.assertEqual(result['sampled_data_wake_connections'], 1)
        self.assertEqual(result['fraction_lower'], .5)
        self.assertEqual(result['fraction_upper'], .5)
        self.assertEqual([result['durations'][k]['p50'] for k in result['durations']], [1000, 10, 30])

    def test_cross_registry_summary_cannot_complete_uncovered_details(self):
        text = profile().replace('event=counts registry=x', 'event=counts registry=y')
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1.0))

    def test_registry_count_mismatches_cannot_cancel_out(self):
        text = (profile().replace('parks=1 wakes=1 spawns=1 starts=1',
                                  'parks=0 wakes=0 spawns=0 starts=0')
                + profile().replace('registry=x', 'registry=y').replace(
                    'parks=1 wakes=1 spawns=1 starts=1', 'parks=2 wakes=2 spawns=2 starts=2'))
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1.0))

    def test_matching_counts_in_each_registry_allow_exact_fraction(self):
        text = profile() + profile().replace('registry=x', 'registry=y')
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertTrue(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, .5))

    def test_data_wake_closed_before_spawn_keeps_conservative_bounds(self):
        text = (profile().splitlines()[0] + '\n'
                + 'idle-latency event=counts registry=x parks=1 data_wakes=1 starts=0 limit=4096\n')
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertEqual(result['sampled_data_wake_connections'], 0)
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (0.0, 1.0))

    def test_missing_data_wake_counter_cannot_prove_coverage(self):
        result = p.attribution(profile().replace(' data_wakes=1', ''), {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1.0))

    def test_partial_data_wake_coverage_does_not_exclude_unstarted_wake(self):
        text = profile() + ('idle-latency event=park registry=x id=2 peer=127.0.0.1:8 park_ns=20\n'
                          'idle-latency event=counts registry=x parks=2 data_wakes=2 starts=1 limit=4096\n')
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1.0))

    def test_confirmed_no_data_wakes_can_report_exact_zero(self):
        for text in (profile(kind='eof'),
                     profile().splitlines()[0] + '\n'
                     + 'idle-latency event=counts registry=x parks=1 data_wakes=0 starts=0 limit=4096\n'):
            result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
            self.assertTrue(result['detail_complete'])
            self.assertEqual((result['fraction_lower'], result['fraction_upper']), (0.0, 0.0))

    def test_data_wake_count_mismatches_cannot_cancel_across_registries(self):
        text = (profile().replace('data_wakes=1', 'data_wakes=0')
                + profile().replace('registry=x', 'registry=y').replace('data_wakes=1', 'data_wakes=2'))
        result = p.attribution(text, {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1.0))

    def test_dual_stack_peer_matches_ipv4_driver(self):
        result = p.attribution(profile(peer='[::ffff:127.0.0.1]:7'), {'127.0.0.1:7'})
        self.assertEqual(result['sampled_data_wake_connections'], 1)
        self.assertEqual(result['park_confirmed_connections'], 1)

    def test_exhausted_samples_are_bounds_not_exact_fraction(self):
        result = p.attribution(profile(cap=True), {'127.0.0.1:7', '127.0.0.1:8'})
        self.assertFalse(result['detail_complete'])
        self.assertEqual((result['fraction_lower'], result['fraction_upper']), (.5, 1))

    def test_eof_is_not_request_wake_and_other_peers_excluded(self):
        self.assertEqual(p.attribution(profile(kind='eof'), {'127.0.0.1:7'})['sampled_data_wake_connections'], 0)
        self.assertEqual(p.attribution(profile(), {'127.0.0.1:8'})['sampled_data_wake_connections'], 0)

    def test_missing_counts_and_non_monotonic_times(self):
        self.assertFalse(p.attribution('', {'127.0.0.1:7'})['detail_complete'])
        with self.assertRaisesRegex(ValueError, 'non-monotonic'):
            p.attribution(profile().replace('spawn_ns=1020', 'spawn_ns=0'), {'127.0.0.1:7'})

    def test_host_records_live_activity(self):
        sample = p.host_activity()
        for key in ('monotonic_ns', 'affinity', 'logical_cpus', 'stat', 'vmstat', 'pressure/cpu', 'pressure/memory', 'processes'):
            self.assertIn(key, sample)
        self.assertGreater(len(sample['processes']), 0)


class DriverTests(unittest.IsolatedAsyncioTestCase):
    async def test_response_valid_and_wrong_framing_status_body_eof(self):
        good = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        async def check(payload):
            reader = asyncio.StreamReader()
            reader.feed_data(payload)
            reader.feed_eof()
            await p.response(reader, b'ok')
        await check(good)
        for payload in (good.replace(b'200', b'500'), good.replace(b'ok', b'no'),
                        good[:-1], good.replace(b'Content-Length: 2', b'Content-Length: 2\r\nContent-Length: 2'),
                        good.replace(b'Content-Length: 2', b'Transfer-Encoding: chunked'),
                        good.replace(b'Content-Length: 2', b'Content-Length: 3'),
                        good.replace(b'Content-Length: 2', b'BadHeader')):
            with self.subTest(payload=payload):
                with self.assertRaises((ValueError, asyncio.IncompleteReadError)):
                    await check(payload)

    async def fixture(self, mode):
        async def handle(reader, writer):
            try:
                while True:
                    await reader.readuntil(b'\r\n\r\n')
                    if mode == 'timeout':
                        await asyncio.sleep(.1)
                    elif mode == 'eof':
                        return
                    else:
                        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n' + (b'ok' if mode == 'ok' else b'no'))
                        await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
        server = await asyncio.start_server(handle, '127.0.0.1', 0)
        conn = await p.Connection().open('127.0.0.1', server.sockets[0].getsockname()[1])
        try:
            result = await p.fixed_rate([conn], b'GET / HTTP/1.1\r\nHost: test\r\n\r\n', b'ok', 20, .15, .03, 8)
            self.assertEqual(result['offered'], 3)
            self.assertEqual(result['ok'] + sum(result['errors'].values()) + result['dropped'], 3)
            self.assertEqual(result['valid'], mode == 'ok')
            if mode == 'ok':
                self.assertEqual(result['ok'], 3)
                self.assertEqual(result['corrected_response_ns']['n'], 3)
            else:
                self.assertGreater(sum(result['errors'].values()), 0)
        finally:
            await conn.close()
            server.close()
            await server.wait_closed()

    async def test_fixed_rate_counts_all_failures(self):
        for mode in ('ok', 'wrong-body', 'timeout', 'eof'):
            with self.subTest(mode=mode):
                await self.fixture(mode)

    async def test_generator_drops_are_not_hidden(self):
        class Slow:
            async def request(self, *args):
                await asyncio.sleep(.02)
        result = await p.fixed_rate([Slow()], b'', b'', 1000, .03, .1, 1)
        self.assertFalse(result['valid'])
        self.assertGreater(result['dropped'], 0)
        self.assertEqual(result['offered'], result['ok'] + result['dropped'])

    async def test_whole_driver_small_fixture(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            log, output, body = [Path(d)/name for name in ('stdout', 'output.json', 'body')]
            log.write_text('')
            body.write_bytes(b'ok')
            sequence = 0
            active = {}
            handlers = set()
            async def handle(reader, writer):
                nonlocal sequence
                handlers.add(asyncio.current_task())
                address = writer.get_extra_info('peername')
                peer = f'{address[0]}:{address[1]}'
                try:
                    while True:
                        await reader.readuntil(b'\r\n\r\n')
                        with log.open('a') as f:
                            if peer in active:
                                f.write(profile(peer).splitlines()[1].replace('id=1', f'id={active[peer]}') + '\n')
                            sequence += 1
                            active[peer] = sequence
                            f.write(profile(peer).splitlines()[0].replace('id=1', f'id={sequence}') + '\n')
                        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
                        await writer.drain()
                except (OSError, asyncio.IncompleteReadError):
                    pass
                finally:
                    writer.close()
                    handlers.discard(asyncio.current_task())
            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            args = argparse.Namespace(url=f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}/',
                host='test', body_file=body, profile_log=log, output=output,
                probes=1, connections=2, park_ms=1, timeout=.5, rate=20, duration=.15, queue_limit=8)
            try:
                self.assertTrue(await p.run(args))
                import json
                result = json.loads(output.read_text())
                self.assertEqual(result['rate']['offered'], 3)
                self.assertEqual(result['rate']['ok'], 3)
                self.assertEqual(result['fixed_connections']['connections'], 2)
                self.assertEqual(result['parked_probes']['sampled_data_wake_connections'], 1)
                self.assertTrue(result['host'])
                self.assertFalse(result['parked_probes']['detail_complete'], 'missing summary must remain visible')
            finally:
                server.close()
                await server.wait_closed()
                if handlers:
                    await asyncio.gather(*list(handlers))

    async def test_probe_requires_server_park_record(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d)/'stdout'
            log.write_text('')
            with self.assertRaisesRegex(RuntimeError, 'not confirmed'):
                await p.confirm_parks(log, 0, {'127.0.0.1:7'}, .01)
            log.write_text(profile())
            await p.confirm_parks(log, 0, {'127.0.0.1:7'}, .01)


if __name__ == '__main__':
    unittest.main()
