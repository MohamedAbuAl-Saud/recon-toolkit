# recon-toolkit

A dependency-free reconnaissance CLI for authorized security testing. It combines a threaded TCP connect port scanner, subdomain enumeration from a wordlist plus certificate transparency logs, and an HTTP security header audit that writes the whole picture into a JSON and Markdown report.

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this exists

Most recon work in a first pass is the same three questions: which services are listening, which subdomains exist, and how hardened are the HTTP responses. Answering them usually means three tools with three output formats. `recon-toolkit` answers all three from one binary with one report, and it runs on a stock Python install with no third-party packages.

## Features

- **Port scanning** over TCP connect with a configurable worker pool, per-port timing and service name mapping.
- **Banner grabbing** on open ports, with an HTTP probe for web ports.
- **Subdomain enumeration** from a built-in 60-label wordlist or your own file, plus certificate transparency lookups through `crt.sh`.
- **HTTP header audit** covering CSP, HSTS, framing protection, MIME sniffing, referrer and permissions policies, cookie flags, CORS misconfiguration, HTTPS redirect and technology disclosure banners.
- **Severity model** (`critical`, `high`, `medium`, `low`, `info`) with a per-report summary.
- **Two report formats** written in one run: machine-readable JSON and a human-readable Markdown file with tables.
- **Zero runtime dependencies.** Everything is Python standard library.

## Installation

```bash
git clone https://github.com/MohamedAbuAl-Saud/recon-toolkit.git
cd recon-toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` only installs the test runner. The tool itself has no runtime dependencies.

You can also run it straight from the source tree:

```bash
python3 -m recon scan 127.0.0.1 --ports 1-1024
```

## Usage

```bash
python3 -m recon --help
```

### Port scan

```bash
python3 -m recon scan 127.0.0.1 --ports 8000-9000 --json-out reports/scan.json --md-out reports/scan.md
```

```
target: 127.0.0.1
open ports: 2
  8080/tcp http-proxy | HTTP/1.0 404 Not Found
  9000/tcp unknown
findings: critical=0 high=0 medium=0 low=0 info=0
```

Against a remote host you are authorized to test, the same command returns the exposed services and their banners:

```bash
python3 -m recon scan scanme.nmap.org --ports top --timeout 2
```

`--ports` accepts `top` (31 common ports), a range (`1-1024`) or a list (`22,80,443,8080`). `--workers` controls concurrency and `--timeout` the per-port connect timeout in seconds.

### Subdomain enumeration

```bash
python3 -m recon subdomains example.com --md-out reports/subdomains.md
```

Candidates come from the built-in wordlist and from certificate transparency, and each candidate is resolved with `getaddrinfo`. Pass `--wordlist labels.txt` for your own list, or `--no-crt` to stay off the network beyond DNS.

### HTTP header audit

```bash
python3 -m recon headers https://example.com --md-out reports/headers.md
```

```
target: example.com
http: 200 (https://example.com)
  MEDIUM missing-content-security-policy: Missing Content-Security-Policy header
  MEDIUM missing-strict-transport-security: Missing Strict-Transport-Security header
  MEDIUM missing-x-frame-options: Missing X-Frame-Options header
  LOW    missing-x-content-type-options: Missing X-Content-Type-Options header
  LOW    missing-referrer-policy: Missing Referrer-Policy header
  LOW    missing-permissions-policy: Missing Permissions-Policy header
  INFO   banner-server: Technology disclosure through server header
findings: critical=0 high=0 medium=3 low=3 info=1
```

The audit reports what is missing (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), what is weak (CSP with `unsafe-inline` or `*`, HSTS under six months, CORS wildcard with credentials, cookies without `Secure`/`HttpOnly`/`SameSite`, plain HTTP with no redirect), and what leaks (server and framework banners).

### One combined report

```bash
python3 -m recon full example.com --ports top --json-out reports/full.json --md-out reports/full.md
```

## Screenshots

Port scan against the sanctioned Nmap test host:

![Port scan](docs/screenshots/port-scan.png)

HTTP header audit with findings by severity:

![Header audit](docs/screenshots/header-audit.png)

Subdomain enumeration writing a Markdown report:

![Subdomains](docs/screenshots/subdomains.png)

Test suite:

![Tests](docs/screenshots/tests.png)

## Report structure

The JSON report is stable and easy to consume from other tooling:

```json
{
  "tool": "recon-toolkit",
  "version": "1.0.0",
  "target": "example.com",
  "generated_at": "2026-12-30T18:20:11.412047+00:00",
  "summary": {"critical": 0, "high": 1, "medium": 3, "low": 2, "info": 1},
  "sections": [
    {"name": "headers", "title": "HTTP header audit (https://example.com/)", "kind": "headers", "record": {}, "findings": []}
  ]
}
```

Every finding carries `id`, `severity`, `title`, `detail` and `evidence`, so a report can be diffed between runs or fed into a ticket.

## Project layout

```
recon/
  cli.py           argument parsing and command dispatch
  portscan.py      TCP connect scanner, service map, banner grabbing
  subdomains.py    wordlist and certificate transparency enumeration
  headers.py       HTTP fetch, header rules, cookie and CORS checks
  report.py        JSON and Markdown writers
  utils.py         target normalisation and resolution helpers
tests/             unit tests for every module
```

## Tests

```bash
python3 -m pytest tests -v
```

The suite covers port parsing, real socket scans against a local listener, header rules against recorded responses, subdomain filtering, and both report writers.

## Legal disclaimer

This tool sends real network traffic. Use it only against systems you own or have explicit written permission to test. Running a port scan or header audit against a third-party host without authorization can violate computer misuse laws in your jurisdiction and the terms of service of the hosting provider.

`scanme.nmap.org` is the test host published by the Nmap project for this purpose; the examples above use it and a local loopback address for that reason. The author takes no responsibility for misuse.

## License

MIT, see [LICENSE](LICENSE).

## Author

Mohamed Abu Al-Saud Izzat
Telegram: @A_Y_TR

## Copyright

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.
