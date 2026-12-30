# Developer guide

How recon-toolkit is put together, file by file, and how to extend it.

## Flow

`python3 -m recon headers example.com` enters `recon/cli.py`, which parses the arguments, calls the module for that command, and hands the result to `recon/report.py`, which writes JSON and Markdown. No third party packages are used at runtime; everything is the Python standard library.

## Files

### `recon/cli.py`

The entry point. It defines the four commands (`scan`, `subdomains`, `headers`, `full`) and their options, converts the raw strings into ports and numbers, builds the report sections, and catches `ReconError`, `ValueError` and `OSError` to print a short message and return exit code 1 instead of a stack trace.

### `recon/portscan.py`

- `SERVICE_MAP` maps port numbers to service names so the report reads `ssh` instead of `22`.
- `parse_ports` turns `top`, `1-1024` or `22,80,443` into a sorted, de-duplicated list.
- `scan_host` spreads the ports across a thread pool. Each worker opens a real TCP connection, records the response time, and grabs the first banner line.
- `grab_banner` sends a minimal HTTP request on web ports and reads whatever the service says on the others.

### `recon/subdomains.py`

Candidates come from a built-in 60 label wordlist or from `--wordlist`, plus certificate transparency entries from `crt.sh`. Each candidate is resolved with `getaddrinfo` and only the ones that resolve are reported. A failed network call returns an empty list instead of raising, so the wordlist path still works offline.

### `recon/headers.py`

Fetches the URL once and applies the rules: required security headers, weak CSP, short HSTS, CORS wildcard with credentials, cookies missing `Secure`/`HttpOnly`/`SameSite`, plain HTTP without a redirect, and technology banners. Every finding carries a stable `id`, a `severity`, a `title`, a `detail` and the `evidence` that triggered it, so two reports can be compared.

### `recon/report.py`

`build_report` collects the sections and counts findings by severity. `write_json` writes the machine readable report. `write_markdown` writes a report with a table per section, ordered by severity.

### `recon/utils.py`

Target normalisation (strip scheme and path), IP detection, resolution, and a private address check.

### `tests/`

Real tests rather than placeholders: `test_portscan.py` opens a local listening socket and asserts the scanner sees it, then closes it and asserts it does not. `test_headers.py` feeds recorded responses through the rules. `test_subdomains.py` replaces the network calls with fakes. `test_report.py` checks both writers.

## Adding a rule

Open `recon/headers.py`, add the check inside `audit_headers` with a stable `id`, a `severity`, a `title`, a `detail` and `evidence`. Add a test in `tests/test_headers.py` that builds the response which triggers it. The report picks the finding up automatically.

## Adding a command

Add a parser in `build_parser` inside `cli.py`, write a function that returns a section in the same shape (`name`, `title`, `kind`, `findings`), and call it from `run`.
