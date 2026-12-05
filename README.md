# SENTINEL

**A scope-locked web security scanner for authorized testing.** It checks a host you are allowed to test, keeps every request on that host, and reports only findings it has evidence for: as text, JSON, HTML, Markdown or SARIF, from the CLI, a web console, or a GitHub Action.

[![CI](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

[Türkçe README](docs/README.tr.md)

![SENTINEL CLI scan](docs/images/cli-scan.png)

> ⚠️ **Scan only what you are allowed to.** Written permission, a bug bounty scope, or a system you own.

## Why SENTINEL

Most open-source DAST tools are either a single-purpose script or a heavy suite that sprays injection payloads at whatever it reaches. SENTINEL sits in between:

- **Scope lock.** A scan requests the target host only. Other domains are touched only if you name them with `--scope`.
- **Evidence over noise.** A header, CORS or policy-file finding is raised only when the response that proves it was actually received. Stated severity is kept as reported.
- **Safe defaults.** The default `bounty` profile runs no injection. Injection and SSRF modules exist but stay off until you name them with `-m`.
- **Fits CI.** SARIF output goes straight into GitHub code scanning, and the Action fails closed: a scan that did not finish never passes the gate.
- **Red and blue in one place.** High and critical findings feed a hardening score and an incident tracker in the same web console.

## Quick start

Python 3.10+ and [Poetry](https://python-poetry.org/):

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
poetry install

poetry run sentinel -u https://example.com --no-interactive        # bounty profile
poetry run sentinel -u https://example.com --profile api -o sarif  # another preset, SARIF report
poetry run python web_app.py                                       # web console on http://127.0.0.1:8000
```

Or with Docker:

```bash
docker build -t sentinel .
docker run --rm -p 8000:8000 sentinel
```

Reports are written to `output/reports/`.

![SENTINEL web console](docs/images/web-interface.png)

## Profiles and modules

| Profile | What it runs |
|---|---|
| `bounty` (default) | recon, security headers, CORS, misconfiguration, security.txt, robots.txt, secrets in JavaScript, open redirect, JWT, GraphQL |
| `recon` | recon, subdomains, robots.txt, security.txt, secrets in JavaScript, WAF detection, headers |
| `api` | API, JWT, GraphQL, CORS, rate limiting, authentication |
| `config` | headers, misconfiguration, CORS, CSRF, security.txt, robots.txt, cloud storage exposure |

48 modules are registered in total, covering the OWASP Top 10. List or pick them with `-m`, for example `-m headers_scanner,cors_scanner`. Modules that send attack payloads (SQLi, XSS, command injection, SSRF, XXE and similar) never run unless you name them, and only belong in an engagement that allows them.

**Out of scope by design:** webshell deployment, data extraction, password cracking, persistence, C2, and traffic that hides the client. SENTINEL finds and reports; it does not weaponize.

## GitHub Action

```yaml
name: DAST
on: [workflow_dispatch]

permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: halilberkayy/SENTINEL@main
        with:
          target_url: https://staging.example.com   # a host you are allowed to scan
          severity_threshold: high                  # fail on high or critical
```

| Input | Default | Meaning |
|---|---|---|
| `target_url` | required | `http://` or `https://` URL |
| `modules` | empty (bounty profile) | comma-separated module ids |
| `severity_threshold` | `high` | fail at or above `critical`, `high`, `medium`, `low` |
| `output_format` | `sarif` | `sarif`, `json`, `html`, `txt` |
| `timeout` | `600` | seconds, 30-3600 |
| `rate_limit` | `10` | requests per second, 1-100 |
| `fail_on_vulnerability` | `true` | fail the job when the threshold is crossed |
| `upload_sarif` | `true` | send SARIF to GitHub code scanning |

Outputs: `vulnerability_count`, `critical_count`, `high_count`, `medium_count`, `low_count`, `scan_passed`, `sarif_file`.

## CLI reference

```text
sentinel -u URL [options]

  -m, --modules TEXT         module ids, comma-separated (overrides --profile)
  --profile NAME             bounty | recon | api | config
  --scope DOMAIN             extra domain the scan may touch (repeatable)
  -o, --output FORMAT        txt | json | html | md | sarif
  --output-file PATH         also write the report to PATH
  --json-summary PATH        severity counts as JSON, for CI gates
  --rate-limit N             requests per second (0.1-100)
  --no-interactive           no prompts (CI)
```

## Project layout

```text
src/sentinel_dast/
  cli/          command-line entry points
  core/         scan engine, scope, HTTP client, config, database
  modules/      one file per check (BaseScanner subclasses)
  reporting/    txt / json / html / md / SARIF formatters, PoC and MITRE mapping
  blueteam/     hardening score, incident tracker, IOC checks
  api/, web/    FastAPI service and the web console backend
web/            web console front end
wordlists/      discovery and signature lists
tests/          unit and integration tests
```

## Development

```bash
poetry install
poetry run ruff check src tests
poetry run black --check src tests
poetry run pytest tests/unit/ -o addopts=
```

Adding a check is one file in `src/sentinel_dast/modules/` and one line in the registry; see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Halil Berkay Şahin
