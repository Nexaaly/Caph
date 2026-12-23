#!/usr/bin/env python3
"""Generate docs/rfcs.md: every RFC Caph implements or must read.

Only the curation below is hand-maintained (which RFC, its tier, why it matters).
Titles, status, obsolescence and updates come from the official RFC Editor index
on every run, so the document cannot drift from the source of truth:

  * a curated RFC that becomes obsolete fails the run and names its replacement,
  * an update to a curated RFC that is not itself curated is listed for review,
  * any new mail-related RFC published after BASELINE is listed as a candidate.

Usage:
  python3 tools/rfcs.py              write docs/rfcs.md
  python3 tools/rfcs.py --fetch      also download the RFC texts into docs/rfc/
  python3 tools/rfcs.py --check      exit 1 on obsolete, unreviewed or new RFCs
"""

import argparse
import re
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "rfcs.md"
CACHE = ROOT / "docs" / "rfc"
INDEX_URL = "https://www.rfc-editor.org/rfc-index.xml"
TEXT_URL = "https://www.rfc-editor.org/rfc/rfc{n}.txt"
NS = {"r": "https://www.rfc-editor.org/rfc-index"}

# Highest RFC number reviewed for this list (2026-09-28). Newer mail-related
# RFCs are reported as candidates until they are curated or ignored below.
BASELINE = 10050

TIERS = {
    "MUST": "Required before Caph replaces Caddy in production.",
    "SHOULD": "Needed for good interoperability and a solid v1.",
    "LATER": "Feature work after v1.",
    "READ": "Guidance and background. Read it; there is nothing to implement directly.",
}

# (number, tier, why it matters for Caph)
SECTIONS = [
    ("Guidance", [
        (9205, "READ", "BCP 56: building protocols with HTTP. How an HTTP intermediary is expected to behave."),
        (7457, "READ", "Known attacks on TLS. The threat model behind our TLS defaults."),
        (9852, "READ", "BCP: new protocols using TLS must require TLS 1.3. Applies to our admin and control protocols."),
        (10095, "READ", "Protecting credentials with HTTP APIs: HTTP to HTTPS redirect pitfalls for authenticated API traffic (2026)."),
        (5234, "READ", "ABNF, the grammar notation of every HTTP RFC."),
        (7405, "READ", "Case-sensitive strings in ABNF."),
    ]),
    ("HTTP semantics and HTTP/1.1", [
        (9110, "MUST", "HTTP semantics: methods, status codes, fields, intermediaries (section 7.6), conditional and range requests."),
        (9112, "MUST", "HTTP/1.1 framing. Sections 6.3 and 11 define the smuggling defenses our parser enforces."),
        (9931, "MUST", "Optimistic protocol transitions in HTTP/1.1: upgrade and smuggling hazards for proxies (2026)."),
        (10036, "MUST", "Incremental forwarding: stream bodies as they arrive instead of buffering (SSE, uploads, 2026)."),
        (3986, "MUST", "URI syntax and dot-segment removal, the basis of fail-closed path canonicalization."),
        (6585, "MUST", "Status codes 428, 429, 431, 511. 429 answers per visitor rateLimit rejections; 431 answers oversized headers."),
        (8615, "MUST", "Well known URIs (/.well-known/acme-challenge, and the sole hidden directory exception under serveFiles)."),
        (10008, "SHOULD", "The QUERY method (2026): forwarded like any other method token."),
        (8297, "SHOULD", "103 Early Hints, forwarded to clients."),
        (9651, "SHOULD", "Structured field values (Proxy-Status, Priority)."),
        (6265, "SHOULD", "Cookies. The sticky-session cookie and never mangling Set-Cookie."),
        (9457, "SHOULD", "Problem details for admin API errors."),
        (7617, "LATER", "Basic authentication directive."),
    ]),
    ("Proxy and security headers", [
        (6797, "MUST", "HSTS."),
        (7239, "SHOULD", "The Forwarded header, offered next to the de facto X-Forwarded-* headers."),
        (9209, "SHOULD", "Proxy-Status: machine-readable reasons for proxy-generated errors."),
        (8586, "SHOULD", "CDN-Loop: detect request loops through chained proxies."),
        (8246, "SHOULD", "Immutable responses for fingerprinted static assets."),
        (9532, "LATER", "Proxy-Status next-hop aliases."),
        (9440, "LATER", "Client-Cert header for forwarding mTLS identities to upstreams."),
    ]),
    ("HTTP/2", [
        (9113, "SHOULD", "HTTP/2: framing, flow control, stream limits, connection-specific header rules."),
        (7541, "SHOULD", "HPACK header compression, with the Appendix C test vectors."),
        (9218, "SHOULD", "Extensible prioritization (Priority header and PRIORITY_UPDATE)."),
        (8441, "MUST", "WebSockets over HTTP/2: extended CONNECT bridged to an HTTP/1.1 upgrade upstream (caph-http fields.rs, mux_io.rs)."),
        (8336, "LATER", "ORIGIN frame for connection coalescing."),
    ]),
    ("WebSocket", [
        (6455, "MUST", "WebSocket over HTTP/1.1 Upgrade: tunneled byte for byte; we make and check the key for HTTP/2 and HTTP/3 clients."),
        (7692, "READ", "permessage-deflate. Passed through untouched."),
    ]),
    ("TLS", [
        (9846, "MUST", "TLS 1.3 (2026 revision, obsoletes 8446)."),
        (9325, "MUST", "BCP 195: TLS configuration. TLS 1.2 remains allowed for older clients."),
        (8996, "MUST", "TLS 1.0 and 1.1 deprecated."),
        (10015, "MUST", "Obsolete TLS 1.2 key exchange methods deprecated (2026)."),
        (10024, "MUST", "Post-quantum hybrid key agreement (X25519MLKEM768), on by default (2026)."),
        (6066, "MUST", "TLS extensions, including SNI for certificate selection."),
        (7301, "MUST", "ALPN: h2 and http/1.1."),
        (5280, "MUST", "X.509 certificates and path validation."),
        (9525, "MUST", "Service identity: verifying upstream certificates by name."),
        (8470, "SHOULD", "Early data in HTTP. 0-RTT stays off; this defines the rules if it is ever enabled."),
        (9149, "SHOULD", "TLS ticket requests."),
        (9851, "READ", "TLS 1.2 is in feature freeze (2026)."),
        (9954, "READ", "Hybrid key exchange in TLS 1.3 (design background)."),
        (8449, "READ", "Record size limit extension (handled by rustls)."),
        (8879, "READ", "Certificate compression (rustls needs off-policy crates for it)."),
        (9849, "LATER", "Encrypted Client Hello (2026)."),
        (9848, "LATER", "Publishing ECH keys in DNS HTTPS records (2026)."),
        (9460, "LATER", "SVCB and HTTPS DNS records (advertise HTTP/3 and ECH)."),
    ]),
    ("Certificates and ACME", [
        (8555, "MUST", "ACME: accounts, orders, authorizations, HTTP-01 and DNS-01 (section 8.4, through the delegated `acme_dns` zone), finalize, download."),
        (8737, "LATER", "TLS-ALPN-01 challenge (not implemented; Caph uses HTTP-01 and delegated DNS-01)."),
        (9773, "SHOULD", "ACME Renewal Information: the CA tells us when to renew."),
        (8659, "MUST", "CAA: `caph check` evaluates issue and issuewild (sections 3, 4.3) for each wildcard before it is ordered."),
        (8657, "MUST", "CAA accounturi and validationmethods: honored by `caph check`; the log prints an accounturi record to add."),
        (8738, "LATER", "ACME IP address identifiers."),
        (9444, "LATER", "ACME for subdomains."),
        (8739, "LATER", "Short-term automatically renewed certificates (STAR)."),
        (6960, "LATER", "OCSP, for stapling certificates that still carry an OCSP URL (Let's Encrypt no longer does)."),
        (9162, "READ", "Certificate Transparency 2.0 (experimental)."),
        (9608, "READ", "Certificates without revocation information, like Let's Encrypt short-lived certificates. Never require it."),
        (2136, "LATER", "DNS UPDATE: an alternative to the delegated `acme_dns` zone for DNS-01, for DNS hosts that offer it."),
        (8945, "LATER", "TSIG, to authenticate DNS UPDATE."),
        (3007, "LATER", "Secure DNS dynamic update."),
        (7766, "MUST", "DNS over TCP for authoritative replies and truncated-query retries."),
    ]),
    ("JOSE, keys and encodings used by ACME", [
        (7515, "MUST", "JSON Web Signature: the ACME request envelope."),
        (7517, "MUST", "JSON Web Key: the account key in the JWS header."),
        (7518, "MUST", "JSON Web Algorithms: ES256 with the fixed 64-byte r||s signature."),
        (7638, "MUST", "JWK thumbprint for the key authorization."),
        (4648, "MUST", "Base64url without padding."),
        (2986, "MUST", "PKCS #10 certificate signing requests."),
        (5480, "MUST", "Elliptic curve SubjectPublicKeyInfo (P-256)."),
        (8813, "MUST", "Clarifications for EC SubjectPublicKeyInfo (key usage and parameters in our CSR)."),
        (5758, "MUST", "ecdsa-with-SHA256 algorithm identifiers in the CSR and certificates."),
        (5958, "MUST", "PKCS #8 private keys, as generated by aws-lc-rs and loaded by rustls."),
        (7468, "MUST", "PEM textual encoding for stored certificates and keys."),
        (2104, "READ", "HMAC, used for External Account Binding."),
        (9864, "READ", "Fully-specified JOSE algorithms (2025). ES256 stays valid for ACME."),
    ]),
    ("Compression", [
        (1951, "MUST", "DEFLATE: our own encoder for `encode gzip` and `encode deflate`."),
        (1950, "MUST", "zlib format: what the `deflate` content coding actually is (RFC 9110 section 8.4.1.2)."),
        (1952, "MUST", "gzip container format."),
        (7932, "MUST", "Brotli: our own encoder for `encode br`, and precompressed .br files."),
        (8878, "MUST", "Zstandard: our own encoder for `encode zstd`, and precompressed .zst files."),
        (9659, "MUST", "Zstandard as an HTTP content coding: the 8 MB window limit."),
        (9842, "LATER", "Compression dictionary transport: the dcb and dcz content codings."),
        (8188, "READ", "aes128gcm content coding: end-to-end encryption, not compression; never ours to apply."),
        (9841, "LATER", "Shared Brotli."),
    ]),
    ("Caching", [
        (9111, "SHOULD", "Shared response-cache rules implemented in caph-cache; wired into caph-proxy."),
        (9211, "SHOULD", "Cache-Status rendering implemented in caph-cache; wired into caph-proxy."),
        (9213, "LATER", "Targeted cache control (CDN-Cache-Control)."),
        (5861, "SHOULD", "Stale-while-revalidate and stale-if-error decisions implemented in caph-cache; wired into caph-proxy."),
        (9875, "LATER", "HTTP cache groups."),
    ]),
    ("Connections and name resolution", [
        (8305, "SHOULD", "Happy Eyeballs v2 for dual-stack upstream connections."),
        (9293, "READ", "TCP."),
        (5482, "MUST", "TCP user timeout: Linux TCP_USER_TIMEOUT (30 s) terminates stuck zero window TCP sockets."),
        (7413, "READ", "TCP Fast Open. Deliberately not used: browsers dropped it."),
        (1034, "MUST", "DNS concepts: authoritative zones and empty non-terminals."),
        (1035, "MUST", "DNS wire format, names, records and UDP replies in caph-dns."),
        (2181, "MUST", "DNS clarifications for record sets and authoritative replies."),
        (2308, "MUST", "Negative DNS answers carry a one-second SOA."),
        (4034, "MUST", "DS record wire format for delegation checks."),
        (4343, "MUST", "DNS ASCII case-insensitive matching with original case preserved."),
        (5452, "MUST", "DNS resolver query IDs and response matching."),
        (6891, "MUST", "EDNS OPT, UDP payload size and BADVERS replies."),
        (8020, "MUST", "NXDOMAIN cuts require empty non-terminals to answer NODATA."),
        (8482, "MUST", "Minimal ANY answers from the authoritative zone."),
        (9156, "MUST", "QNAME minimisation exercises empty non-terminal answers."),
        (6840, "READ", "DNSSEC clarifications: resolvers set AD (5.7) and CD in queries; caph-dns accepts both."),
        (4592, "READ", "Wildcards in DNS; the ACME zone has none, but they define what an empty non-terminal is."),
        (9471, "READ", "Glue in referrals; our NS host lies outside the delegated zone, so none is needed."),
        (9499, "READ", "DNS terminology."),
        (9520, "READ", "Resolvers cache resolution failures for up to 5 minutes: the DNS-01 readiness probe must allow for it."),
    ]),
    ("QUIC and HTTP/3 (separate project)", [
        (8999, "LATER", "Version-independent properties of QUIC."),
        (9000, "MUST", "QUIC transport: our own implementation in caph-quic."),
        (9001, "MUST", "TLS for QUIC: rustls::quic does the handshake and AEAD; we do packet protection framing and key updates."),
        (9002, "MUST", "QUIC loss detection and congestion control (NewReno), ours."),
        (9114, "MUST", "HTTP/3 over our QUIC."),
        (9204, "MUST", "QPACK; we run it with a zero-capacity dynamic table."),
        (9220, "MUST", "WebSockets over HTTP/3: the same extended CONNECT bridge on our QUIC."),
        (9221, "LATER", "QUIC datagrams."),
        (9287, "LATER", "Greasing the QUIC bit."),
        (9368, "LATER", "Compatible version negotiation."),
        (9369, "LATER", "QUIC version 2."),
        (8899, "LATER", "Path MTU discovery for datagram transports."),
        (9412, "LATER", "ORIGIN extension in HTTP/3."),
        (7838, "SHOULD", "Advertising HTTP/3 on TCP responses via the `Alt-Svc` header and HTTP/2 `ALTSVC` frame."),
        (9297, "LATER", "HTTP datagrams and capsules."),
        (9298, "LATER", "Proxying UDP in HTTP (CONNECT-UDP)."),
        (9484, "LATER", "Proxying IP in HTTP (CONNECT-IP)."),
        (10069, "LATER", "Managing Multiple Paths for a QUIC Connection (2026)."),
        (9308, "READ", "Applicability of QUIC."),
        (9312, "READ", "Manageability of QUIC (load balancers, connection IDs)."),
    ]),
]

# RFCs reviewed on 2026-09-28 and deliberately left out. Keeps --check quiet.
IGNORED = {
    # DNS extensions not implemented by the small authoritative zone.
    1101, 1183, 1876, 1982, 1995, 1996, 3425, 5936, 6604, 8490, 8767, 9103, 9619,
    # DNSSEC validation and signing are not ours to do: the zone is unsigned.
    4033, 4035, 4470, 6014, 8749, 9077, 9824, 9905,
    # IDNA: names reach caph-dns as ASCII A-labels, compared per RFC 4343.
    5890,
    # X.509 path validation internals, handled by rustls-webpki.
    6818, 9549, 9598, 9618, 9925, 10007,
    # Registries, media types and algorithms we never use.
    5967, 6151, 7936, 8307, 8447, 8820, 9654,
}

# Obsolete RFCs kept on purpose because deployed software still speaks them.
KEEP_OBSOLETE = set()

# Not RFCs, but a production proxy misses them at its peril.
NON_RFC = [
    ("HAProxy PROXY protocol v1/v2", "Carries the real client address from a load balancer in front of us."),
    ("ITU-T X.690 (DER)", "The encoding of certificates, CSRs and keys that our DER reader and writer implement."),
    ("ACME profiles (IETF draft)", "Let's Encrypt `classic`, `tlsserver` and `shortlived` profiles."),
    ("Let's Encrypt rate limits", "50 new certificates per registered domain per week; plan onboarding and DNS-01 around it."),
    ("CA/Browser Forum Baseline Requirements", "Certificate lifetimes are shrinking to 47 days by 2029, so renewal must be fully automatic."),
    ("Prometheus text exposition format", "The metrics format our admin endpoint serves."),
    ("PortSwigger HTTP request smuggling research", "Real-world desync classes our HTTP/1.1 parser must reject."),
    ("h2spec and hpack-test-case", "Conformance suites for our HTTP/2 and HPACK implementations."),
]


# The IANA HTTP Content Coding Registry, and our decision for every entry.
# A new registration fails --check until it is decided here.
CODINGS_URL = "https://www.iana.org/assignments/http-parameters/http-parameters.xml"
CODINGS = {
    "gzip": "encode: our own encoder (RFC 1952).",
    "x-gzip": "Alias of gzip (RFC 9110 section 8.4.1.3); accepted in Accept-Encoding.",
    "deflate": "encode: zlib framing around our DEFLATE encoder (RFC 1950).",
    "zstd": "encode: our own encoder (RFC 8878, window per RFC 9659).",
    "br": "encode: our own encoder (RFC 7932).",
    "identity": "No transformation; always acceptable unless refused with q=0.",
    "dcb": "Later: dictionary-compressed Brotli (RFC 9842), needs the dictionary negotiation.",
    "dcz": "Later: dictionary-compressed zstd (RFC 9842), needs the dictionary negotiation.",
    "compress": "Skipped: LZW (1985) is obsolete and no browser asks for it.",
    "x-compress": "Skipped: alias of compress.",
    "aes128gcm": "Skipped: encryption by the origin (RFC 8188), not a proxy's job.",
    "exi": "Skipped: W3C Efficient XML Interchange; a format the origin chooses, not a proxy.",
    "pack200-gzip": "Skipped: Java archives only, and pack200 was removed from the JDK.",
}


def audit_codings() -> list[str]:
    """Registered content codings with no decision in CODINGS."""
    cached = CACHE / "http-parameters.xml"
    if not cached.exists() or time.time() - cached.stat().st_mtime > 86400:
        with urllib.request.urlopen(CODINGS_URL, timeout=120) as response:
            cached.write_bytes(response.read())
    ns = {"i": "http://www.iana.org/assignments"}
    registry = ET.parse(cached).getroot().find("i:registry[@id='content-coding']", ns)
    names = [r.findtext("i:name", "", ns).strip().lower() for r in registry.findall("i:record", ns)]
    return sorted(n for n in names if n not in CODINGS)


def load_index() -> dict[int, dict]:
    CACHE.mkdir(parents=True, exist_ok=True)
    (CACHE / ".gitignore").write_text("*\n!.gitignore\n")
    cached = CACHE / "rfc-index.xml"
    if not cached.exists() or time.time() - cached.stat().st_mtime > 86400:
        with urllib.request.urlopen(INDEX_URL, timeout=120) as response:
            cached.write_bytes(response.read())
    def text(entry: ET.Element, path: str) -> str:
        found = entry.find(path, NS)
        return found.text or "" if found is not None else ""

    def refs(entry: ET.Element, path: str) -> list[int]:
        return [int((d.text or "RFC0")[3:]) for d in entry.findall(path, NS)]

    index = {}
    for entry in ET.parse(cached).getroot().findall("r:rfc-entry", NS):
        index[int(text(entry, "r:doc-id")[3:])] = {
            "title": " ".join(text(entry, "r:title").split()),
            "status": text(entry, "r:current-status").title(),
            "year": text(entry, "r:date/r:year"),
            "wg": text(entry, "r:wg_acronym"),
            "obsoleted_by": refs(entry, "r:obsoleted-by/r:doc-id"),
            "updated_by": refs(entry, "r:updated-by/r:doc-id"),
        }
    return index


WATCH_WGS = {"httpbis", "quic", "tls", "acme", "uta", "masque", "httpapi", "webtrans", "hybi"}
WATCH_TITLE = re.compile(r"(HTTPS?|TLS|QUIC|ACME|WebSocket|Forwarded|Alt-Svc|Structured Field|Zstandard|Brotli)|Transport Layer Security|Automated Certificate|Encrypted Client Hello", re.I)


def audit(index):
    curated = {n for _, entries in SECTIONS for n, _, _ in entries}
    duplicates = [n for _, entries in SECTIONS for n, _, _ in entries]
    duplicates = sorted({n for n in duplicates if duplicates.count(n) > 1})
    missing = sorted(n for n in curated if n not in index)
    obsolete = sorted((n, index[n]["obsoleted_by"]) for n in curated
                      if n in index and index[n]["obsoleted_by"] and n not in KEEP_OBSOLETE)
    unreviewed = sorted({u for n in curated if n in index for u in index[n]["updated_by"]
                         if u not in curated and u not in IGNORED and not index.get(u, {}).get("obsoleted_by")})
    new = sorted(n for n, e in index.items() if n > BASELINE and n not in curated and n not in IGNORED
                 and not e["obsoleted_by"] and (e["wg"] in WATCH_WGS or WATCH_TITLE.search(e["title"])))
    return duplicates, missing, obsolete, unreviewed, new


def render(index, findings, codings) -> str:
    duplicates, missing, obsolete, unreviewed, new = findings
    counts = {tier: 0 for tier in TIERS}
    for _, entries in SECTIONS:
        for _, tier, _ in entries:
            counts[tier] += 1
    lines = [
        "# RFCs for Caph",
        "",
        "Generated by `python3 tools/rfcs.py` from the official RFC Editor index. Do not edit by hand;",
        "change the curation in `tools/rfcs.py` and regenerate. Titles and status are live from the index.",
        "",
        "| Tier | Meaning | Count |",
        "| --- | --- | ---: |",
        *(f"| **{tier}** | {meaning} | {counts[tier]} |" for tier, meaning in TIERS.items()),
        "",
    ]
    if obsolete or unreviewed or new or missing or duplicates or codings:
        lines += ["## Needs review", ""]
        lines += [f"- New IANA content coding `{c}`: decide in `CODINGS`." for c in codings]
        lines += [f"- RFC {n} is obsolete; replaced by {', '.join(f'RFC {r}' for r in by)}." for n, by in obsolete]
        lines += [f"- RFC {n} updates a curated RFC and is not curated: {index[n]['title']}." for n in unreviewed]
        lines += [f"- New since baseline: RFC {n}, {index[n]['title']} ({index[n]['year']})." for n in new]
        lines += [f"- RFC {n} is not in the index." for n in missing]
        lines += [f"- RFC {n} is listed more than once." for n in duplicates]
        lines.append("")
    for title, entries in SECTIONS:
        lines += [f"## {title}", "", "| RFC | Tier | Title | Status | Why it matters |", "| ---: | --- | --- | --- | --- |"]
        for n, tier, why in entries:
            e = index.get(n, {"title": "?", "status": "?", "year": "?", "obsoleted_by": []})
            status = f"{e['status']}, {e['year']}"
            if e["obsoleted_by"]:
                status += " (obsoleted by " + ", ".join(f"RFC {r}" for r in e["obsoleted_by"]) + ")"
            lines.append(f"| [{n}](https://www.rfc-editor.org/rfc/rfc{n}) | {tier} | {e['title']} | {status} | {why} |")
        lines.append("")
    lines += ["## HTTP content codings (IANA registry)", "",
              "Checked against the live registry on every run.", "",
              "| Coding | Decision |", "| --- | --- |"]
    lines += [f"| `{name}` | {decision} |" for name, decision in CODINGS.items()]
    lines.append("")
    lines += ["## Essential non-RFC references", "", "| Reference | Why it matters |", "| --- | --- |"]
    lines += [f"| {name} | {why} |" for name, why in NON_RFC]
    lines.append("")
    return "\n".join(lines)


def fetch_texts(tiers):
    for _, entries in SECTIONS:
        for n, tier, _ in entries:
            target = CACHE / f"rfc{n}.txt"
            if tier in tiers and not target.exists():
                with urllib.request.urlopen(TEXT_URL.format(n=n), timeout=60) as response:
                    target.write_bytes(response.read())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fetch", action="store_true", help="download RFC texts into docs/rfc/")
    parser.add_argument("--tiers", default="MUST,SHOULD,READ", help="tiers to download with --fetch")
    parser.add_argument("--check", action="store_true", help="exit 1 when anything needs review")
    args = parser.parse_args()

    index = load_index()
    findings = audit(index)
    codings = audit_codings()
    OUT.write_text(render(index, findings, codings))
    total = sum(len(entries) for _, entries in SECTIONS)
    print(f"wrote {OUT.relative_to(ROOT)}: {total} RFCs in {len(SECTIONS)} sections")
    for label, items in zip(("duplicates", "missing", "obsolete", "unreviewed updates", "new since baseline"), findings):
        if items:
            print(f"{label}: {items}")
    if args.fetch:
        fetch_texts(set(args.tiers.split(",")))
        print(f"RFC texts in {CACHE.relative_to(ROOT)}/")
    if codings:
        print(f"undecided content codings: {codings}")
    if args.check and (any(findings) or codings):
        sys.exit(1)


if __name__ == "__main__":
    main()
