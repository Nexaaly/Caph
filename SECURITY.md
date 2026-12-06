# Security Policy

Caph is an internet-facing reverse proxy, TLS terminator, HTTP/1.1–3 server,
ACME client, and delegated DNS-01 responder. We take security vulnerabilities
seriously.

## Supported Versions

Security fixes are released on the latest `1.x` minor/patch version.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use GitHub's private vulnerability reporting on this repository
(**Security → Advisories → Report a vulnerability**).

Please include:
- A clear description of the issue and affected component (e.g., `caph-http`,
  `caph-quic`, `caph-tls`, `caph-proxy`, `caph-acme`, `caph-dns`, `caph-files`).
- Exact reproduction steps, minimal proof-of-concept input, or packet trace.
- The `caph version` output and platform/kernel details.

We will acknowledge reports promptly, investigate, and coordinate disclosure
once a fix is available.
