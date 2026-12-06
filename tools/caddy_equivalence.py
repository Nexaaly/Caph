#!/usr/bin/env python3
"""Caddy equivalence gate: the same requests to Caddy and to Caph must get
the same status, the same significant headers and the same decoded body.

Uses a realistic multi-site Caddyfile (or --caddyfile PATH) with local
addresses, site root and upstream ports, and generates the Caphfile via
`caph import-caddy`, so this also tests the translator. Caddy runs in Docker
(caddy:2.10); a small stdlib HTTP server stands in for the API and app
backends and echoes what it received.

    python3 tools/caddy_equivalence.py [--caph target/release/caph]

Exits non-zero on any unexplained difference. Differences we make on purpose
are listed in INTENTIONAL with the reason.
"""

import argparse
import gzip
import http.client
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from compression import zstd  # Python 3.14+
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

DEFAULT_CADDYFILE = r"""{
    email {$ACME_EMAIL}
    admin localhost:2019
}

example.com {
    encode zstd gzip
    root * /srv/site/current
    @lookup path /api/lookup/* /api/company-search/* /api/company-suggestions/* /api/waitlist
    handle @lookup {
        reverse_proxy 127.0.0.1:8081 {
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /api/* {
        respond "Not found" 404
    }
    handle {
        try_files {path} {path}.html {path}/index.html
        file_server
    }
    header X-Content-Type-Options nosniff
    header Referrer-Policy strict-origin-when-cross-origin
    header Strict-Transport-Security "max-age=31536000"
    header X-Frame-Options DENY
    header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
}

www.example.com {
    header Strict-Transport-Security "max-age=31536000"
    header X-Frame-Options DENY
    header X-Content-Type-Options nosniff
    header Referrer-Policy strict-origin-when-cross-origin
    header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'"
    redir https://example.com{uri} permanent
}

app.example.com {
    @login path /login
    rewrite @login /
    reverse_proxy 127.0.0.1:8090
}

import /etc/caddy/sites/*.caddy
"""

# Headers whose values must match exactly (when present on either side).
COMPARED = [
    "content-type", "location", "content-encoding", "vary", "content-range", "allow",
    "x-content-type-options", "referrer-policy", "strict-transport-security",
    "x-frame-options", "content-security-policy", "accept-ranges",
]

# (header, reason) differences that are deliberate. Server/Via/Date/ETag
# values are implementation details and never compared.
INTENTIONAL = {
    "error-body": "error bodies differ: Caddy sends none or Go's text, Caph a short status line such as `404 Not Found`",
    "etag-format": "ETag values differ in format; both are validated by the 304 checks instead",
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Backend(http.server.BaseHTTPRequestHandler):
    """Echoes the request as JSON; a large JSON body exercises compression."""

    def do_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        payload = {
            "path": self.path,
            "method": self.command,
            "xff": self.headers.get("X-Forwarded-For"),
            "host": self.headers.get("Host"),
            "body": body.decode("utf-8", "replace"),
            "filler": ["caph equivalence"] * (60 if "big" in self.path else 1),
        }
        data = json.dumps(payload, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_any

    def log_message(self, *args):
        pass


def make_site(root: Path):
    (root / "docs").mkdir(parents=True)
    (root / "assets").mkdir()
    (root / "index.html").write_text("<h1>Example</h1>\n" * 60)
    (root / "pricing.html").write_text("<h1>Pricing</h1>\n" * 60)
    (root / "docs" / "index.html").write_text("<h1>Docs</h1>\n")
    (root / "assets" / "app.js").write_text("console.log('caph');\n" * 200)
    (root / "assets" / "logo.png").write_bytes(bytes(range(256)) * 16)
    (root / "a b.txt").write_text("spaced name\n")
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    root.chmod(0o755)


def localize(caddyfile: str, port: int, api: int, app: int) -> str:
    """Caddyfile with local addresses, root and upstreams."""
    text = caddyfile
    text = text.replace("    email {$ACME_EMAIL}\n", "")
    for host in ["www.example.com", "app.example.com", "example.com"]:
        local = host.replace(".com", ".test")
        text = text.replace(f"\n{host} {{", f"\nhttp://{local}:{port} {{")
    text = text.replace("https://example.com{uri}", f"http://example.test:{port}{{uri}}")
    text = text.replace("/srv/site/current", "/srv/site")
    text = text.replace("127.0.0.1:8081", f"127.0.0.1:{api}")
    text = text.replace("127.0.0.1:8090", f"127.0.0.1:{app}")
    text = "\n".join(l for l in text.splitlines() if not l.startswith("import "))
    return text


def request(port, method, host, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", host)
    for name, value in (headers or {}).items():
        conn.putheader(name, value)
    conn.endheaders()
    response = conn.getresponse()
    body = response.read()
    result = {
        "status": response.status,
        "headers": {k.lower(): v for k, v in response.getheaders()},
        "body": body,
    }
    conn.close()
    encoding = result["headers"].get("content-encoding")
    if encoding == "gzip":
        result["body"] = gzip.decompress(body)
    elif encoding == "zstd":
        result["body"] = zstd.decompress(body)
    return result


def corpus(port):
    """(label, method, host, path, headers) triples, some using earlier answers."""
    main = f"example.test:{port}"
    return [
        ("home", "GET", main, "/", {}),
        ("home gzip", "GET", main, "/", {"Accept-Encoding": "gzip"}),
        ("home browser", "GET", main, "/", {"Accept-Encoding": "gzip, deflate, br, zstd"}),
        ("home br only", "GET", main, "/", {"Accept-Encoding": "br"}),
        ("home zstd weighted down", "GET", main, "/", {"Accept-Encoding": "zstd;q=0.5, gzip"}),
        ("pretty url", "GET", main, "/pricing", {}),
        ("html file", "GET", main, "/pricing.html", {}),
        ("dir without slash", "GET", main, "/docs", {}),
        ("dir with slash", "GET", main, "/docs/", {}),
        ("js gzip", "GET", main, "/assets/app.js", {"Accept-Encoding": "gzip"}),
        ("js plain", "GET", main, "/assets/app.js", {}),
        ("png gzip offered", "GET", main, "/assets/logo.png", {"Accept-Encoding": "gzip"}),
        ("space in name", "GET", main, "/a%20b.txt", {}),
        ("head", "HEAD", main, "/pricing", {}),
        ("range", "GET", main, "/pricing.html", {"Range": "bytes=0-9"}),
        ("range suffix", "GET", main, "/pricing.html", {"Range": "bytes=-5"}),
        ("range unsatisfiable", "GET", main, "/pricing.html", {"Range": "bytes=99999-"}),
        ("missing file", "GET", main, "/missing", {}),
        ("api lookup", "GET", main, "/api/lookup/12345678", {}),
        ("api lookup gzip", "GET", main, "/api/company-search/big?q=caph", {"Accept-Encoding": "gzip"}),
        ("api lookup browser", "GET", main, "/api/company-search/big?q=caph", {"Accept-Encoding": "gzip, deflate, br, zstd"}),
        ("api waitlist post", "POST", main, "/api/waitlist", {"Content-Length": "0"}),
        ("api other", "GET", main, "/api/other", {}),
        ("api exact prefix", "GET", main, "/api/waitlist/extra", {}),
        ("www redirect", "GET", f"www.example.test:{port}", "/pricing?x=1", {}),
        ("app login rewrite", "GET", f"app.example.test:{port}", "/login", {}),
        ("app other", "GET", f"app.example.test:{port}", "/dashboard?tab=2", {}),
    ]


def compare(label, a, b, failures, notes):
    """a = Caddy, b = Caph."""
    if a["status"] != b["status"]:
        failures.append(f"{label}: status Caddy {a['status']} vs Caph {b['status']}")
        return
    error = a["status"] >= 400
    for name in COMPARED:
        if error and name == "content-type":
            continue  # error bodies differ on purpose, see INTENTIONAL
        va, vb = a["headers"].get(name), b["headers"].get(name)
        if name == "content-type" and va and vb:
            va, vb = va.lower().replace(" ", ""), vb.lower().replace(" ", "")
        if name == "vary" and va and vb:
            va = ",".join(sorted(v.strip().lower() for v in va.split(",")))
            vb = ",".join(sorted(v.strip().lower() for v in vb.split(",")))
        if va != vb:
            failures.append(f"{label}: {name} Caddy {va!r} vs Caph {vb!r}")
    body_a, body_b = a["body"], b["body"]
    if a["headers"].get("content-type", "").startswith("application/json"):
        ja, jb = json.loads(body_a or b"null"), json.loads(body_b or b"null")
        body_a, body_b = json.dumps(ja, sort_keys=True).encode(), json.dumps(jb, sort_keys=True).encode()
    if body_a != body_b:
        if error:
            notes.add("error-body")
        else:
            failures.append(f"{label}: body differs\n  Caddy: {body_a[:120]!r}\n  Caph:  {body_b[:120]!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--caph", default=str(REPO / "target" / "release" / "caph"))
    parser.add_argument("--caddyfile", default=None)
    args = parser.parse_args()
    if not shutil.which("docker"):
        sys.exit("docker is required for the Caddy side")

    work = Path(tempfile.mkdtemp(prefix="caph-equivalence-"))
    site = work / "site"
    make_site(site)
    api, app = free_port(), free_port()
    for port in (api, app):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Backend)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    caddy_port, caph_port = free_port(), free_port()
    source = Path(args.caddyfile).read_text() if args.caddyfile else DEFAULT_CADDYFILE
    caddyfile = localize(source, caddy_port, api, app)
    (work / "Caddyfile").write_text("{\n    admin off\n    auto_https off\n}\n\n" + caddyfile.split("}\n", 1)[1])
    # The Caphfile comes from the translator, on Caph's own port.
    translated = subprocess.run(
        [args.caph, "import-caddy", str(work / "Caddyfile")],
        capture_output=True, text=True,
    )
    if translated.returncode != 0:
        sys.exit(f"import-caddy failed:\n{translated.stderr}")
    caphfile = translated.stdout.replace(f":{caddy_port}", f":{caph_port}").replace("/srv/site", str(site))
    # The translation has no global block (admin and auto_https were dropped),
    # so ours only adds a private admin socket.
    (work / "Caphfile").write_text(f"{{\n    admin {work / 'admin.sock'}\n}}\n\n{caphfile}")

    container = f"caph-eq-{os.getpid()}"
    caddy = subprocess.Popen(
        ["docker", "run", "--rm", "--name", container, "--network", "host",
         "-v", f"{work / 'Caddyfile'}:/etc/caddy/Caddyfile:ro", "-v", f"{site}:/srv/site:ro",
         "caddy:2.10", "caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    caph = subprocess.Popen([args.caph, "run", "--config", str(work / "Caphfile")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for port in (caddy_port, caph_port):
            deadline = time.time() + 20
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    if time.time() > deadline:
                        who = "caddy" if port == caddy_port else "caph"
                        proc = caddy if port == caddy_port else caph
                        proc.terminate()
                        sys.exit(f"{who} never listened:\n{proc.stderr.read().decode()[-2000:]}")
                    time.sleep(0.2)

        failures, notes = [], set()
        for label, method, host, path, headers in corpus(caddy_port):
            a = request(caddy_port, method, host, path, headers)
            b = request(caph_port, method, host.replace(str(caddy_port), str(caph_port)), path, headers)
            # Redirect targets name each server's own port.
            if "location" in b["headers"]:
                b["headers"]["location"] = b["headers"]["location"].replace(str(caph_port), str(caddy_port))
            if b["headers"].get("content-type", "").startswith("application/json") and b["body"]:
                payload = json.loads(b["body"])
                payload["host"] = (payload.get("host") or "").replace(str(caph_port), str(caddy_port))
                b["body"] = json.dumps(payload).encode()
            compare(label, a, b, failures, notes)

        # Where Caph fails closed on purpose; Caddy's answer is printed
        # for the record, Caph's is asserted.
        stricter = [
            ("climb above root", f"example.test:{{}}", "/../pricing.html", 400),
            ("encoded slash", f"example.test:{{}}", "/assets%2fapp.js", 400),
            ("encoded NUL", f"example.test:{{}}", "/a%00b", 400),
            ("unknown host", "unknown.test:{}", "/", 421),
        ]
        for label, host, path, expected in stricter:
            a = request(caddy_port, "GET", host.format(caddy_port), path)
            b = request(caph_port, "GET", host.format(caph_port), path)
            print(f"stricter: {label}: Caddy {a['status']}, Caph {b['status']}")
            if b["status"] != expected:
                failures.append(f"{label}: Caph should answer {expected}, got {b['status']}")
        dot = request(caph_port, "GET", f"example.test:{caph_port}", "/assets/../pricing.html")
        if dot["status"] != 200:
            failures.append(f"dot segments inside the root should resolve, got {dot['status']}")

        # Validators must revalidate on each server with its own ETag.
        for port in (caddy_port, caph_port):
            host = f"example.test:{port}"
            first = request(port, "GET", host, "/pricing.html", {})
            etag = first["headers"].get("etag")
            again = request(port, "GET", host, "/pricing.html", {"If-None-Match": etag or '"none"'})
            if again["status"] != 304:
                failures.append(f"304 revalidation on port {port}: got {again['status']}")
        notes.add("etag-format")

        total = len(corpus(caddy_port))
        for note in sorted(notes):
            print(f"intentional: {INTENTIONAL[note]}")
        if failures:
            print(f"\n{len(failures)} difference(s) in {total} requests:")
            for f in failures:
                print(f"  - {f}")
            sys.exit(1)
        print(f"\nOK: {total} requests matched Caddy (plus 304 revalidation on both)")
    finally:
        caph.terminate()
        subprocess.run(["docker", "stop", "-t", "1", container], capture_output=True)
        caddy.wait(timeout=10)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
