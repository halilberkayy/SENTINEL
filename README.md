# SENTINEL

A scope-locked web security platform split into two tiers: **SENTINEL Core** for passive auditing and Blue Team operations, and **SENTINEL Licensed** for active assessments gated by Ed25519 signatures. Every request stays on the target host unless you pass `--scope`, and findings are only raised when a response actually proves them.

[![CI](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/halilberkayy/SENTINEL/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://python.org)
[![License: Dual-Tier](https://img.shields.io/badge/license-Core%20%2B%20Licensed-red.svg)](LICENSE)

[Türkçe README](docs/README.tr.md)

> **Authorization notice:** Run SENTINEL only against systems you own, engagements with signed Rules of Engagement (RoE), or hosts explicitly listed in a bug bounty scope. Unauthorized scanning violates computer crime statutes (including CFAA, TCK 243/244, and the Computer Misuse Act). Active testing modules stay locked unless you hold a signed Ed25519 license issued to an authorized operator.

![SENTINEL Security Operations Console](docs/images/web-interface.png)

## How the two tiers work

SENTINEL ships with 62 registered modules.

**SENTINEL Core** runs out of the box with no license key. It covers 21 passive and posture modules (recon, security headers, CORS, misconfiguration, policy files, JavaScript secret detection, cloud storage, dependencies, logging, and passive AI/LLM endpoint exposure) plus the full Blue Team Workbench: HTTP/TLS/DNS/SRI hardening, Python AST taint SAST, Dockerfile/Kubernetes/Terraform IaC checks, Apache/Nginx access log threat analysis, CISA KEV 2026 matching, Sigma/ModSecurity/Nginx rule generation, and a SHA-256 evidence vault with automatic secret redaction.

**SENTINEL Licensed** unlocks the remaining 41 active testing modules and third-party wrappers (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`). Access is enforced inside `ScannerEngine`, the CLI, and the HTTP API via offline Ed25519 tokens (`SENTINEL-LIC-V1`). Licenses support expiration dates, optional domain restrictions (`--domain`), and local revocation.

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

Same-host links are followed by default so POST endpoints are reachable; `--no-crawl` maps
only the given URL.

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

`program scan` refuses an out-of-scope target before sending a request, adds in-scope
domains as allowed follow hosts, and drops findings whose evidence URL falls outside the
program (reporting how many it dropped).

Bounty classes covered beyond the injection engines:

| Class | Module | Proof |
|---|---|---|
| Subdomain takeover | `subdomain_takeover` | 14 hosting-service fingerprints + dangling CNAME |
| Email spoofability | `email_security` | SPF qualifier, DMARC policy, DKIM selector, MX |
| IDOR | `idor_scanner` | object-swap stability (listings and unstable pages excluded) |
| Blind XSS | `blind_xss` | OOB callback, per-input token |
| Cache poisoning | `cache_poisoning` | poison survives a request without the header |
| OAuth misconfiguration | `oauth_scanner` | redirect_uri accepted to attacker host, state optional, implicit flow |

Profiles: `bounty` (10 modules), `bounty_full` (15), `recon` (9), `injection` (10),
`api` (6), `config` (7).

## Autonomous corporate playbooks

Instead of selecting modules by hand for every engagement, `sentinel-playbook` runs multi-stage scenarios sequentially and finishes with False-Positive Critic deduplication, defensive rule output, and a SHA-256 evidence record.

| Playbook ID | Scenario | Stages | Modules | Edition |
|---|---|---:|---:|---|
| `corporate_perimeter_audit` | External perimeter and hardening | 4 | 13 | Core |
| `ai_llm_cloud_audit` | AI/LLM, MCP, and cloud-native exposure | 3 | 9 | Core |
| `compliance_owasp_baseline` | OWASP 2025/2026 and compliance pre-audit | 3 | 11 | Core |
| `api_posture_review` | Passive REST, GraphQL, and JWT review | 2 | 7 | Core |
| `corporate_web_pentest` | Authorized OWASP Top 10 web assessment | 3 | 16 | Licensed |
| `api_microservices_pentest` | Authorized REST, GraphQL, gRPC, and WebSocket test | 3 | 15 | Licensed |
| `infra_network_edge_pentest` | Ports, edge services, and third-party toolchain | 3 | 11 | Licensed |
| `fintech_ecommerce_pentest` | Auth, race conditions, injection, mass assignment | 3 | 15 | Licensed |
| `bounty_recon_to_report` | Bug bounty: surface → injection → logic → OOB | 4 | 22 | Licensed |

![SENTINEL Playbooks](docs/images/playbooks.png)

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Start the local web dashboard (binds to 127.0.0.1:8000 by default)
python3 web_app.py

# Start the Enterprise REST API (JWT-authenticated; also the Docker default CMD)
scanner-api
# or: uvicorn sentinel_dast.api.app:app --host 0.0.0.0 --port 8000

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
- **Enterprise API (`scanner-api` / `sentinel_dast.api.app`)** is the containerized production service (`Dockerfile` default `CMD`), enforcing JWT authentication on `/api/v1/*` and exposing `/health`, `/ready`, `/metrics`, and `/`.
- **Outbound AI reporting** is disabled by default. Generating AI narratives via `/api/ai/generate` or `AINarrator` requires explicit opt-in (`SENTINEL_AI_OPT_IN=true` and `opt_in_external_ai=true`), and outbound prompts use an allowlisted summary with URL query strings, secrets, raw headers, cookies, and raw evidence stripped. Local exports (`/api/scans/{scan_id}/export` in JSON, SARIF, Markdown, and HTML) remain fully offline.

### Managing Ed25519 licenses

```bash
# Administrator machine: create signing keypair and activate local enterprise license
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
poetry run ruff check src tests
poetry run black --check src tests
python3 scripts/sync_requirements.py --check
poetry run pytest tests/ -o addopts= -q
```

Security disclosures: [SECURITY.md](SECURITY.md)

## License

[SENTINEL Dual-Tier Source-Available & Commercial License](LICENSE), Copyright 2024-2026 Halil Berkay Şahin.
