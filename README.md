# SENTINEL

A scope-locked web security platform split into two tiers: **SENTINEL Core** for passive auditing and Blue Team operations, and **SENTINEL Active** for active assessments, which run only with an Ed25519-signed operator license. Every request stays on the target host unless you pass `--scope`, and findings are only raised when a response actually proves them.

[![CI](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://python.org)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Türkçe README](docs/README.tr.md) · [Terms of Use](TERMS_OF_USE.md) · [Security](SECURITY.md) · [Bug bounty workflow](docs/BUG_BOUNTY.md)

> **Authorization notice:** Run SENTINEL only against systems you own, engagements with signed Rules of Engagement (RoE), or hosts explicitly listed in a bug bounty scope. Unauthorized scanning violates computer crime statutes (including CFAA, TCK 243/244, and the Computer Misuse Act). Active testing modules stay locked unless you hold a signed Ed25519 license issued to an authorized operator.

![SENTINEL Security Operations Console](docs/images/web-interface.png)

## What's in the box

| Area | What you get |
|---|---|
| Scanner | 63 modules, six profiles (`bounty`, `bounty_full`, `recon`, `injection`, `api`, `config`), auto mode in the dashboard that chains follow-up modules from what discovery finds, crawling of same-host links and forms |
| Proof | 206 payload vectors, 188 of them with an automatic oracle (reflection, boolean pair, time delay, column count, OOB, field echo); a detection benchmark lab in CI (12/12 found, 0/12 false positives); OWASP Juice Shop 7/7 and DVWA 6/6 documented weaknesses with each module pointed at the endpoint, 6/7 and 6/6 when the scan starts from the home page, see `docs/BENCHMARK.md` |
| Scope | Target-host lock, `--scope` for extra domains, bug bounty program files with exclusions, redirect checks on every hop |
| Playbooks | 9 multi-stage scenarios (4 Core, 5 Active) with false-positive review and an evidence record |
| Blue Team | Hardening grader, Python AST taint SAST, IaC checks, access log analysis, CISA KEV matching, validated Sigma/ModSecurity/Nginx rules, Purple Team loop (`sentinel-purple`), SIEM export (Splunk HEC, Elasticsearch, JSONL for Wazuh), scheduled diff scans (`sentinel-monitor`), SQLite history with a hash-chained audit log, SHA-256 evidence vault, incident tracker |
| Repo audit | `sentinel-audit`: endpoints, SAST, secrets, CI/CD and supply chain across languages, with a CI gate (`--fail-on`) |
| Output | JSON, SARIF, Markdown, HTML, PDF and plain text exports; a GitHub Action (`action.yml`) for SARIF upload |
| Interfaces | CLI tools, a local web dashboard, and a JWT/RBAC REST API for team deployments (Docker image included) |

## How the two tiers work

SENTINEL ships with 63 registered modules.

**SENTINEL Core** runs out of the box with no license key. It covers 21 passive and posture modules (recon, security headers, CORS, misconfiguration, policy files, JavaScript secret detection, cloud storage, dependencies, logging, and passive AI/LLM endpoint exposure) plus the full Blue Team Workbench: HTTP/TLS/DNS/SRI hardening, Python AST taint SAST, Dockerfile/Kubernetes/Terraform IaC checks, Apache/Nginx access log threat analysis, CISA KEV 2026 matching, Sigma/ModSecurity/Nginx rule generation, and a SHA-256 evidence vault with automatic secret redaction.

**SENTINEL Active** covers the remaining 42 modules: 37 active testing modules plus the five third-party tool wrappers (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`). Access is enforced inside `ScannerEngine`, the CLI, and the HTTP API via offline Ed25519 tokens (`SENTINEL-LIC-V1`). Licenses support expiration dates, optional domain restrictions (`--domain`), and local revocation. A domain-restricted license has to cover every `--scope` domain too, through a wildcard, or the scan refuses to start.

## Scope lock

The HTTP client is bound to the target host before any module runs. A request to any other host is dropped before it is sent, and so is a redirect to one: redirects are followed one hop at a time and each hop is checked against the scope. The target's `www` twin is the one exception: when `example.com` redirects to `www.example.com` (or the other way round), that host joins the scope, because it is the same site behind a canonical redirect. Any other domain still needs `--scope`, and a bug bounty program filter can still refuse the twin. When a redirect moves to another host, downgrades `https` to `http`, or changes port, the session cookie, the `Authorization` header and every header passed with `--header`/`--bearer` are removed first. An off-scope redirect comes back to the module as the 3xx response itself.

## Evidence, not guesses

Every finding declares how it was proven. A scanner that only asks "does this response look
odd?" reports HTML-escaped reflections, error footers present on every page, and pages that
are merely slow. SENTINEL compares each probe against a baseline instead:

| Oracle | Proof shape |
|---|---|
| `reflection` | The vector reached a sink the browser executes (HTML body, attribute break-out, script string break-out), with the dangerous characters still literal |
| `boolean_pair` | A TRUE variant renders like the clean page while its FALSE sibling diverges, or a status code flips while the control holds |
| `time_delay` | The delay repeats across attempts and clears a control request carrying the same syntax without the delay |
| `column_count` | A NULL ladder finds the UNION arity, then a marker placed in that column appears alone (an echoed payload does not count) |
| `oob` | The target called the callback host. No response parsing involved |
| `field_echo` | A field the UI never sends comes back as data (mass assignment) |

Payloads live in `data/payloads/*.json`, one file per category, each vector carrying its own
oracle:

```bash
sentinel-payload stats                 # 206 vectors, 188 with an automatic oracle
sentinel-payload list -c sqli -t waf-bypass
sentinel-payload guide sqli_bool_true_single
```

Blind vectors (`SSRF`, blind `XXE`, blind command injection) need a callback host:

```bash
export SENTINEL_OOB_BASE_URL=https://<tunnel-host>/oob
```

Unset means OOB vectors are skipped rather than reported without proof.

## Authenticated and crawled scans

Injection engines see query strings, forms, JSON bodies (including those a single-page app
builds with `fetch`/`axios`), headers, cookies and path segments. Authenticated engagements
pass credentials once:

```bash
sentinel -u https://app.example.com --profile injection --no-interactive \
  --bearer "$TOKEN" --cookie "session=abc" --header "X-Tenant: acme"
```

Crawling is on by default; `--no-crawl` maps only the given URL. One site map is built per
scan and shared by every module: up to 30 same-host pages with their query strings and
forms, plus the API routes and parameterised links named in the site's own script bundles,
which is where a single-page app keeps them. Links that would end the session or change
data (logout, sign-out, delete) are not opened. The modules that test one URL at a time
(CORS, error disclosure, open redirect, CSRF) also run on a few site-map URLs suited to
each, and every such finding records its URL. A large site needs more time per module than
the default 45 seconds: set `scanner.module_budget_seconds`.

Sign in through the login form instead of copying cookies. Hidden inputs such as CSRF
tokens are sent along, and `--login-check` names text that only a signed-in page shows, so
a wrong password stops the scan instead of scanning the login page:

```bash
export APP_PASSWORD=...
sentinel -u https://app.example.com/account --profile injection --no-interactive \
  --login-url https://app.example.com/login \
  --login-field email=tester@example.com --login-field password=env:APP_PASSWORD \
  --login-check "Sign out"
```

Add a second account and `bola_scanner` checks object-level authorization: every object
URL the first account can open is requested again as the second account and anonymously,
and a finding needs the second account to get the owner's view while anonymous requests
do not.

```bash
sentinel -u https://app.example.com/account -m bola_scanner --no-interactive \
  --login-url https://app.example.com/login \
  --login-field email=alice@example.com --login-field password=env:ALICE_PASSWORD \
  --alt-login-field email=bob@example.com --alt-login-field password=env:BOB_PASSWORD
```

`--import` seeds the surface from an OpenAPI/Swagger file, a HAR recording or a Burp XML
export, so typed APIs and unlinked POST endpoints are tested without crawling. `--proxy`
sends every request through Burp Suite, Caido or ZAP (`--insecure` when the proxy re-signs
TLS); scope checks run before anything reaches the proxy.

## Bug bounty workflow

A bounty program is the authorization, so the scope lives in a file and every scan is
checked against it. `docs/BUG_BOUNTY.md` has the full workflow.

```bash
sentinel-program add optus --name "Optus Managed Bug Bounty" \
  --domain optus.com.au --wildcard "*.optus.com.au" \
  --exclude status.optus.com.au --reward 150-5000 \
  --platform bugcrowd --header "X-Bug-Bounty: your-handle"

sentinel-program check optus https://app.optus.com.au/login   # exit 0: in scope
sentinel-program check optus https://status.optus.com.au      # exit 1: excluded

sentinel-playbook run bounty_recon_to_report -u https://www.optus.com.au
sentinel-program scan optus -p injection --out-file reports/optus.json
```

Import the scope instead of typing it (HackerOne API with `HACKERONE_API_USERNAME` /
`HACKERONE_API_TOKEN`, Intigriti Researcher API with `INTIGRITI_API_TOKEN`, Bugcrowd Hacker
API with `BUGCROWD_API_TOKEN`, a HackerOne scope CSV, or a text list for YesWeHack and
others; `--brief` reads the rate limit and attribution headers from the program's rules),
then turn a scan into report drafts. Drafts skip findings that are out of scope, tentative or
already in the program's ledger, which is how you avoid reporting your own duplicate:

```bash
sentinel-program import-scope --id acme --handle acme          # HackerOne
sentinel-program import-scope --id acme --bugcrowd acme-bb     # Bugcrowd (--bugcrowd-region eu)
sentinel-program report acme --scan reports/acme.json --min-severity medium
sentinel-program mark acme <draft-id> --status submitted --link <report-url>
sentinel-program ledger acme
```

`program scan` refuses an out-of-scope target before sending a request and installs the
program as a filter on the HTTP client, so excluded hosts receive no traffic even when a
wildcard covers them or a redirect points there. Excluded IP and CIDR ranges are checked
again against every resolved address when a connection opens, and a program's
`rate_limit` caps every attempt and redirect hop. Findings whose evidence URL falls
outside the program are dropped as well, and the summary says how many. Details:
`docs/BUG_BOUNTY.md`.

Bounty classes covered beyond the injection engines:

| Class | Module | Proof |
|---|---|---|
| Subdomain takeover | `subdomain_takeover` | 14 hosting-service fingerprints + dangling CNAME |
| Email spoofability | `email_security` | SPF qualifier, DMARC policy, DKIM selector, MX |
| IDOR | `idor_scanner` | object-swap stability (listings and unstable pages excluded) |
| BOLA (two accounts) | `bola_scanner` | second account gets the owner's object view, anonymous does not |
| Blind XSS | `blind_xss` | OOB callback, per-input token |
| Cache poisoning | `cache_poisoning` | poison survives a request without the header |
| OAuth misconfiguration | `oauth_scanner` | redirect_uri accepted to attacker host, state optional, implicit flow |

Profiles: `bounty` (10 modules), `bounty_full` (15), `recon` (9), `injection` (10),
`api` (6), `config` (7).

## Blue Team integrations

- `sentinel-purple --scan scan.json --log access.log` replays the attacks a scan proved
  against your access log and reports which ones the log analyzer, Sigma and ModSecurity
  rules caught. The generated rules are also checked in the real engines in CI:
  ModSecurity v3 with OWASP CRS, Elasticsearch with pySigma-compiled Sigma queries, and
  `wazuh-logtest` (`docs/BENCHMARK.md`).
- Every finding goes to the SIEM sinks you configure: `SENTINEL_SPLUNK_HEC_URL` +
  `SENTINEL_SPLUNK_HEC_TOKEN`, `SENTINEL_ELASTIC_URL` + `SENTINEL_ELASTIC_API_KEY`, or
  `SENTINEL_SIEM_JSONL` (a 0600 file for a Wazuh agent, Filebeat or Vector). Events use
  Elastic Common Schema field names. `deploy/wazuh/sentinel_rules.xml` turns them into
  Wazuh alerts by severity.
- `sentinel-monitor -u https://app.example.com --every 6h` scans on a schedule and alerts
  only on findings that are new since the last run. The first run records a baseline, and
  SIEM events say which findings are new. `deploy/monitor/` has systemd, cron, Kubernetes
  and compose templates.
- `SENTINEL_SCAN_STORE=sqlite` keeps scan history in SQLite with an append-only audit log
  whose rows chain SHA-256 hashes; `GET /api/audit` shows the log and whether the chain
  still verifies. With `SENTINEL_AUDIT_ANCHOR` pointing at an append-only file on another
  host or volume, a chain someone rebuilt after editing the database fails verification.

## Autonomous corporate playbooks

Instead of selecting modules by hand for every engagement, `sentinel-playbook` runs multi-stage scenarios sequentially and finishes with False-Positive Critic deduplication, defensive rule output, and a SHA-256 evidence record.

| Playbook ID | Scenario | Stages | Modules | Edition |
|---|---|---:|---:|---|
| `corporate_perimeter_audit` | External perimeter and hardening | 4 | 13 | Core |
| `ai_llm_cloud_audit` | AI/LLM, MCP, and cloud-native exposure | 3 | 9 | Core |
| `compliance_owasp_baseline` | OWASP 2025/2026 and compliance pre-audit | 3 | 11 | Core |
| `api_posture_review` | Passive REST, GraphQL, and JWT review | 2 | 7 | Core |
| `corporate_web_pentest` | Authorized OWASP Top 10 web assessment | 3 | 16 | Active |
| `api_microservices_pentest` | Authorized REST, GraphQL, gRPC, and WebSocket test | 3 | 15 | Active |
| `infra_network_edge_pentest` | Ports, edge services, and third-party toolchain | 3 | 11 | Active |
| `fintech_ecommerce_pentest` | Auth, race conditions, injection, mass assignment | 3 | 15 | Active |
| `bounty_recon_to_report` | Bug bounty: surface → injection → logic → OOB | 4 | 22 | Active |

![SENTINEL Playbooks](docs/images/playbooks.png)

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Start the local web dashboard (binds to 127.0.0.1:8000 by default)
python3 web_app.py

# Start the REST API (JWT-authenticated; binds 127.0.0.1:8000 by default)
scanner-api
# The Docker image runs: uvicorn sentinel_dast.api.app:app --host 0.0.0.0 --port 8000

# Run a passive baseline scan from the CLI
sentinel -u https://example.com --profile bounty --no-interactive

# List or run sequential playbooks
sentinel-playbook list
sentinel-playbook run corporate_perimeter_audit -u https://example.com

# Run an offline multi-language repo audit (endpoints, SAST, secrets, CI/CD, supply chain)
sentinel-audit .
sentinel-audit . --format pdf --out repo_audit.pdf
sentinel-audit . --format md --out repo_audit.md --fail-on high
```

### Entry points & security defaults

- **Local Dashboard (`web_app.py` / `sentinel_dast.web.app`)** binds strictly to loopback (`127.0.0.1:8000`) by default. To expose it on a non-loopback interface, you must explicitly opt in (`--allow-remote` or `SENTINEL_WEB_ALLOW_REMOTE=true`) **and** configure `SENTINEL_WEB_AUTH_TOKEN` (minimum 24 characters) or `SENTINEL_JWT_SECRET` / `JWT_SECRET_KEY`; startup and `/api/*` + `/ws` fail closed when authentication is missing.
- **Tokenless local mode is guarded against hostile pages.** A page open in the same browser could otherwise reach `127.0.0.1`. The dashboard answers only requests whose `Host` is a loopback name (add more with `SENTINEL_WEB_ALLOWED_HOSTS`), refuses cross-origin state-changing requests and WebSocket handshakes, and serves every page with a Content-Security-Policy that allows only its own scripts. Values that come from scanned targets are HTML-escaped before they are rendered.
- **REST API (`scanner-api` / `sentinel_dast.api.app`)** is the containerized production service (`Dockerfile` default `CMD`), enforcing JWT authentication on `/api/v1/*` (missing or invalid tokens get `401`) and exposing `/health`, `/ready`, `/metrics`, and `/`. `scanner-api` binds to `127.0.0.1` unless `SENTINEL_API_HOST` is set; auto-reload is on only with `ENVIRONMENT=development` or `SENTINEL_API_RELOAD=1` (`make run-api` sets the former).
- **Outbound AI reporting** is disabled by default. Generating AI narratives via `/api/ai/generate` or `AINarrator` requires explicit opt-in (`SENTINEL_AI_OPT_IN=true` and `opt_in_external_ai=true`), and outbound prompts use an allowlisted summary with URL query strings, secrets, raw headers, cookies, and raw evidence stripped. Local exports (`/api/scans/{scan_id}/export` in JSON, SARIF, Markdown, and HTML) remain fully offline.

### Managing Ed25519 licenses

```bash
# Administrator machine: create a signing keypair and activate a local admin license
sentinel-license admin-init --holder "Admin Name" --email "admin@company.com"

# Issue a scoped license for an authorized security specialist
sentinel-license issue \
  --holder "Specialist Name" \
  --email "specialist@company.com" \
  --org "Security Team" \
  --days 90 \
  --domain "target.company.com" --domain "*.target.company.com"

# Inspect issued records or revoke a compromised token
sentinel-license list-issued
sentinel-license revoke LIC-XXXXXXXXXXXX --reason "Engagement completed"
```

Keep `config/license_private.pem` offline on the issuing machine. Never commit `.pem`, `.lic`, or internal PDF files (`.gitignore` blocks them by default). Revocations are enforced locally via `config/revoked_licenses.json` (or `SENTINEL_REVOKED_LICENSES_FILE`); see [SECURITY.md](SECURITY.md#offline-license-revocation-model) for offline distribution and limitations.

![SENTINEL MITRE ATT&CK Coverage Matrix](docs/images/mitre-matrix.png)

## Out of scope by design

Webshell deployment, data extraction, password cracking, persistence implants, C2, and traffic obfuscation are not part of SENTINEL. The tool detects, verifies, correlates, and reports findings.

## Verification & reproducible installs

`pyproject.toml` and `poetry.lock` are the single authoritative dependency set for CI and Docker. `requirements.txt` is auto-generated from `poetry.lock` (`python3 scripts/sync_requirements.py`) and verified for drift in CI.

```bash
poetry run ruff check src tests scripts benchmarks
poetry run black --check src tests scripts benchmarks
python3 scripts/sync_requirements.py --check
poetry run pytest tests/ -o addopts= -q
```

Security disclosures: [SECURITY.md](SECURITY.md)

## Terms of use

Using SENTINEL means accepting [TERMS_OF_USE.md](TERMS_OF_USE.md) ([Türkçe](docs/KULLANIM_SARTLARI.md)): written authorization for every target, scope files kept current, licenses not shared, and findings reported to the system owner. They are working rules for running the tool; they take away none of the rights the license gives.

## License

[Apache License 2.0](LICENSE), Copyright 2024-2026 Halil Berkay Şahin. See [NOTICE](NOTICE).

The Ed25519 license check that unlocks active modules is part of the code, not a sales license: it records who may run active tests and against which domains. Apache-2.0 lets you change it like any other part of the code.
