#!/usr/bin/env python3
"""Writes seed inputs into corpus/<target>/ so each fuzzer starts from valid
messages (a request, an HTTP/2 exchange, a DNS query, a ClientHello Initial,
a Caphfile) instead of discovering the formats from nothing.

    cd fuzz && python3 seeds.py && cargo +nightly fuzz run <target>
"""

import os
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def seed(target, name, data):
    d = HERE / "corpus" / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)


def frame(kind, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def dns_query(name, qtype):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


seed("h1_request", "get", b"\x10GET /a/b?c=d HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\n\r\n")
seed("h1_request", "chunked", b"\x08POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\nT: 1\r\n\r\n")
seed("h1_request", "length", b"\x00PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\nabc")
seed("h1_response", "ok", b"\x00HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
seed("h1_response", "chunked", b"\x00HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
seed("h1_response", "close", b"\x00HTTP/1.1 200 OK\r\n\r\nuntil close")
settings = frame(4, 0, 0, b"")
get = frame(1, 0x05, 1, bytes([0x82, 0x87, 0x84, 0x41, 0x06]) + b"a.test")
post = frame(1, 0x04, 3, bytes([0x83, 0x87, 0x84, 0x41, 0x06]) + b"a.test") + frame(0, 0x01, 3, b"body")
seed("h2_server", "get", settings + get)
seed("h2_server", "post", settings + frame(4, 1, 0, b"") + post + frame(8, 0, 0, struct.pack(">I", 1000)) + frame(3, 0, 3, struct.pack(">I", 8)))
seed("h2_client", "ok", settings + frame(4, 1, 0, b"") + frame(1, 0x04, 1, bytes([0x88])) + frame(0, 0x01, 1, b"reply"))
seed("hpack", "static", bytes([4, 0x82, 0x86, 0x84, 0x88, 3, 0x40, 0x01, 0x61]))
seed("qpack", "static", bytes([0x00, 0x00, 0xd1, 0xd7, 0xc1]))
overlong_integer = bytes([255, 132, 129, 129, 130, 131, 128, 128, 128, 128, 128, 128])
seed("hpack", "kani_overlong_integer", bytes([len(overlong_integer)]) + overlong_integer)
seed("qpack", "kani_overlong_static_index", bytes([0, 0]) + overlong_integer)
seed("h3_server", "request", bytes([0x06, 3, 0x00, 0x04, 0x00, 0xb0, 8, 0x01, 0x06, 0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50]))
seed("quic_initial", "hello", bytes([1, 0, 0]))
seed("quic_initial", "hello_ping", bytes([1, 0, 1, 0x01]))
seed("quic_packets", "frames", bytes([0x02, 0x05, 0x00, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00, 0x03, 0x61, 0x62, 0x63]))
seed(
    "quic_retry",
    "rfc9001_a4",
    bytes.fromhex(
        "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"
    ),
)
seed("quic_retry", "roundtrip", bytes([0x11] * 8 + [2, 0, 0x11, 0x51, 0, 8] + [0x22] * 8 + [0x33] * 8 + [3, 0, 0, 4, 15, 3, 0, 3]))
seed("quic_streams", "data", bytes([0, 0, 0, 0, 5]) + b"hello" + bytes([9, 0, 16, 0, 15, 0]))
seed("uri", "dots", b"/a/./b/../c/%2e%2e/d;p=1/e?x=1&y")
seed("uri", "absolute", b"http://A.test:80/x/%41?q")
seed("fields", "basic", bytes([4, 6]) + b"accept" + bytes([3]) + b"*/*" + bytes([6]) + b"cookie" + bytes([3]) + b"a=1")
seed("dns", "txt", dns_query("example.com.acme.test", 16))
seed("dns", "soa", dns_query("acme.test", 6))
seed("dns", "ent", dns_query("b.acme.test", 16))
seed("caphfile", "staging", (HERE.parent / "deploy/staging/Caphfile.staging").read_bytes())
seed("caphfile", "bench", (HERE.parent / "bench/conf/Caphfile").read_bytes())
seed("caphfile", "preferred", (HERE.parent / "examples/load-balancing.Caphfile").read_bytes())
seed("caphfile", "mixed_site", (HERE.parent / "examples/app-and-files.Caphfile").read_bytes())
seed("caphfile", "bad_commas", b"http://example.test {\n    reverseProxy localhost:9000,,localhost:9001\n}\n")
seed("codec", "json", b'{"status":"valid","identifiers":[{"type":"dns","value":"a.test"}],"n":1.5e3,"t":true}')
with tempfile.TemporaryDirectory() as tmp:
    key, cert = Path(tmp, "k.pem"), Path(tmp, "c.der")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-keyout", key, "-outform", "DER", "-out", cert, "-subj", "/CN=a.test", "-days", "1",
         "-addext", "subjectAltName=DNS:a.test,DNS:*.a.test"],
        check=True, capture_output=True,
    )
    seed("codec", "cert", cert.read_bytes())
seed("cache", "basic", bytes([0, 3, 1, 2, 3, 1, 0, 3]) + b"abc" + bytes([0, 2, 0, 8]) + b"max-age=" + bytes([7, 5]) + b"hello")
seed("encoders", "text", bytes([4, 1, 2, 3, 4]) + b"the quick brown fox jumps over the lazy dog " * 20)
print("seeds written to", HERE / "corpus")
