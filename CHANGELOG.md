# Changelog

All notable changes to SENTINEL are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (license)

- SENTINEL is now licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`), replacing the
  dual-tier source-available license. Package metadata, the Docker image label and module
  headers say `Apache-2.0`. The Ed25519 check on active modules stays as an authorization
  control; the terms of use no longer forbid changing it.
- Wording that read like a paid edition is gone: the active tier is called "Active" instead
  of "Licensed" in the docs, dashboard and CLI; "free", "PRO", "vetted" and
  "Enterprise API" are replaced (the API is the REST API). Command names, API paths, the
  token format and the `enterprise` tier value are unchanged.
- `make help` and `make version` showed 5.0.0; `make version` now reads the version from
  `pyproject.toml`.

### Added (discovery round)

- **Discovery measurement** (`scripts/realapp_check.py --discovery`): one crawl scan per
  app from the home page. Juice Shop 6/7 and DVWA 6/6 at the default 45-second module
  budget (7/7 and 6/6 at 180 seconds), up from 3/7 and 1/6. CI runs it at >= 75%.
- **Shared site map** (`injection.crawl_site`): one crawl per scan for every module, up to
  30 pages, query strings kept, logout and delete links skipped, API routes and
  parameterised links read from same-origin script bundles.
- **Page-level modules on crawled URLs**: with crawling on, CORS, error disclosure, open
  redirect and CSRF also run on site-map URLs suited to each (one per endpoint and
  parameter set). Their merged findings carry a `url`.
- **Bugcrowd Hacker API import** (`import-scope --bugcrowd`, `--bugcrowd-region`), written
  against the published v1 OpenAPI spec. A paused engagement (targets `REDACTED`) is
  refused; VRT exclusions and safe harbor go into the program notes.

### Fixed (discovery round)

- GET form fields were sent as a request body, which `$_GET` never reads: payloads aimed at
  any GET form were lost, in targeted scans as well as crawled ones. They now go in the
  query string.
- The crawler stopped at 8 pages, cut links at `?` and ran once per module.
- `_JS_AXIOS_CALL_RE` was dead code ending in a stray `NEXT`; `discover_json_endpoints`
  now uses it, and axios post/put/patch calls are tested.

### Security (benchmark and integrations round)

- **Dashboard WebSocket took the token in the URL.** URLs end up in proxy and server logs.
  `POST /api/ws/ticket` now issues a single-use ticket valid for 30 seconds, and `/ws`
  accepts `?ticket=`. `?token=` still works, with a warning in the log.
- **Scan history, incidents, engagements and the evidence vault were world-readable.** They
  are now written atomically with mode 0600 in 0700 directories (`utils/private_files.py`).
- **ReDoS in the log analyzer.** The new open-redirect signature backtracked quadratically
  on long hostile request lines (9 KB took 0.12 s and grew with the square), and a first
  fix that bounded the repeats could be bypassed with padding. Redirect parameters are now
  parsed instead of matched, the SSTI signature matches opening delimiters only, nothing is
  truncated, and request lines over 8 KB raise their own "Oversized Request Line" alert.
  The log and purple endpoints run off the event loop. A 2 MB line is analysed in under 3 s.
- **The generated open-redirect ModSecurity rule could be bypassed** with a long parameter
  name. It is now a chained `ARGS` / `MATCHED_VARS_NAMES` rule.
- **Burp XML import refuses entity declarations and external entities at the parser**
  (pyexpat handlers), so neither entity expansion nor XXE applies.

### Added (live verification round)

- **Four more lab classes**: SSRF, XXE, NoSQL injection and CRLF injection, each with a
  safe twin. Benchmark: 12/12 found, 0/12 false positives; purple loop 10/10 observable.
- **Live WAF check** (`scripts/waf_live_check.py`): the generated rules run in ModSecurity
  v3 with OWASP CRS. SENTINEL's rules block 11/11 proven attacks and pass 11 of 12
  ordinary requests; stock CRS at PL1 blocks 7/11.
- **Live SIEM check** (`scripts/siem_live_check.py`): export to Elasticsearch 9.5.7 and
  read back, then every Sigma rule compiled by pySigma and run against the lab's raw
  access log: 10/10 attacks matched, 1/11 ordinary requests flagged.
- **Wazuh rules** (`deploy/wazuh/sentinel_rules.xml`, `scripts/wazuh_live_check.py`): one
  rule per severity plus one for a new high or critical finding from sentinel-monitor;
  8/8 cases as expected in `wazuh-logtest`. Monitor events carry `sentinel.monitor`.
- **Recall on Juice Shop and DVWA** (`scripts/realapp_check.py`): 7/7 and 6/6 documented
  weaknesses, up from 3/7 and 4/6 on the first run.
- **Scheduling templates** for sentinel-monitor (`deploy/monitor/`): systemd service and
  timer, crontab, Kubernetes CronJob, compose.
- **External audit anchor** (`SENTINEL_AUDIT_ANCHOR`): each audit row's hash also goes to
  an append-only file, so a chain rebuilt by someone who can write the database fails
  verification.
- **Bug bounty**: CIDR and dash ranges in scope and exclusions, enforced at connection
  time; `rate_limit` per program; `import-scope --brief` and `--intigriti`.

### Fixed (live verification round)

- A payload was appended as a second copy of an existing parameter; Flask and Django
  never saw it and Express answered 500. It now replaces the parameter.
- Form requests dropped the submit button, so PHP forms that check for it ignored every
  payload.
- `exception_scanner` and `supply_chain_scanner` never read a response body.
- ModSecurity refused to load the generated rules (`severity:'HIGH'`); XXE had no rule.
- The CRLF Sigma rule missed upper-case `%0D` in Elasticsearch, whose wildcards are
  case-sensitive on keyword fields.
- NoSQLi missed boolean pairs that do not resemble the baseline; CRLF payloads were
  double-encoded.

### Security (live verification round)

- Excluded IP ranges are checked against every resolved address when a connection opens,
  every redirect hop waits on the rate limiter, and IPv4-mapped, 6to4 and Teredo forms
  cannot slip past an IPv4 exclusion.
- Program files and imports refuse routing, framing and identity headers.
- Error bodies are read with a size cap and credential matches are masked in findings.

### Added (benchmark and integrations round)

- **Detection benchmark** (`scripts/benchmark.py`, `benchmarks/lab_app.py`,
  `docs/BENCHMARK.md`). A loopback-only lab with a vulnerable and a safe twin for eight
  classes; CI fails below 85% recall or on any false positive.
- **Purple Team loop** (`blueteam/purple_loop.py`, `sentinel-purple`,
  `POST /api/v1/blueteam/purple/evaluate`). Replays proven attacks against the access log
  and reports which ones the log analyzer, Sigma and ModSecurity rules catch. Sigma rules
  are validated (`validate_sigma_rule`); SSTI and open-redirect detections were added.
- **Form login before a scan** (`--login-url`, `--login-field name=value|name=env:VAR`,
  `--login-check`). Hidden inputs such as CSRF tokens travel with the credentials, success
  is verified, and the login URL must be in scope.
- **`bola_scanner`** (licensed, registry now 63): replays the first account's object URLs
  as a second account (`--alt-cookie`, `--alt-bearer`, `--alt-header`,
  `--alt-login-field`) and anonymously; reports only when the second account gets the
  owner's view and anonymous requests do not.
- **Upstream proxy** (`--proxy http://127.0.0.1:8080`, `--insecure`) for Burp Suite, Caido
  or ZAP. Scope checks still run first.
- **Surface import** (`--import`): OpenAPI/Swagger (JSON or YAML), HAR and Burp XML seed
  every module that maps the surface. The existing `points_from_openapi` is now used.
- **SIEM export** (`core/siem.py`): every finding as one ECS-named event to Splunk HEC,
  Elasticsearch `_bulk` or a 0600 JSON-lines file for Wazuh, Filebeat or Vector.
- **SQLite scan store** (`SENTINEL_SCAN_STORE=sqlite`) with a hash-chained audit log and
  `GET /api/audit`. JSON stays the default; a legacy `scans.json` is imported once.
- **`sentinel-monitor`**: scheduled scans that alert only on findings new since the last
  run (`--every 6h`, `--min-severity`, `--fail-on-new`).
- **Bug bounty**: `sentinel-program import-scope` (HackerOne API or CSV, text lists for
  other platforms), `report` (HackerOne / Bugcrowd drafts with CVSS, curl PoC and masked
  credentials, skipping out-of-scope, tentative and already-reported findings), `mark` and
  `ledger` (per-program duplicate memory).

### Fixed (benchmark and integrations round)

- `open_redirect_scanner` never found anything: it passed httpx's `follow_redirects` to
  aiohttp (a swallowed `TypeError`) and tested parameters in set order, so the real
  redirect parameter was often skipped. It now passes `allow_redirects=False` and tests
  discovered parameters first.
- Sigma rules used the invalid status `production` and broke on keywords containing `'`.
- `web/tasks.py` leaked the tool HTTP client when a tool raised.

### Security

- **Redirects could leave the scope and carry credentials.** The HTTP client let aiohttp
  follow `Location` headers to any host, and aiohttp strips only `Authorization`, so the
  session cookie and `--header` values reached whatever host the target redirected to.
  Redirects are now followed one hop at a time, each hop is checked against the scope, and
  cookies plus auth headers are dropped when the host changes, the scheme drops from
  `https` to `http`, or the port changes. An off-scope redirect returns the 3xx response.
  The target's `www`/apex twin is admitted when the target redirects to it, so canonical
  `example.com` -> `www.example.com` redirects keep working; other domains need `--scope`.
- **Bug bounty exclusions only filtered findings.** `sentinel-program scan` now installs the
  program as a host filter on the HTTP client, so excluded hosts get no traffic.
- **Domain-restricted licenses did not cover `--scope`.** Offensive modules now refuse to run
  when a `--scope` domain is not covered by a wildcard in the license.
- **Dashboard XSS from scan data.** Finding titles, descriptions, hardening header values,
  incident fields, IOC results and AI report text are HTML-escaped before rendering. Inline
  scripts and `onclick` handlers moved to static files and event listeners, and every page
  now carries a CSP with `script-src 'self'`.
- **Tokenless dashboard reachable from other sites.** Local mode now rejects non-loopback
  `Host` headers (DNS rebinding), cross-origin state-changing requests (CSRF) and
  cross-origin WebSocket handshakes. `SENTINEL_WEB_ALLOWED_HOSTS` adds trusted host names.
- **ffuf wordlist path.** A wordlist chosen in the dashboard must be a `.txt` file under
  `wordlists/` or `output/wordlists/`; any other path is refused.

### Fixed

- The API returned `500` instead of `401` for a missing or invalid bearer token (an
  `HTTPException` raised inside `BaseHTTPMiddleware` never reached the handlers).
- `/api/v1/stats` showed system-wide counts to every role. Non-admins now see their own
  scans only, and `users_count` is admin-only.
- `/api/mitre/matrix` crashed with `500` once scan history held a mapped finding type.
  It now returns per-tactic techniques, and the ATT&CK map page falls back to it when the
  enterprise API is absent.
- `scanner-api` bound `0.0.0.0` with auto-reload by default. It now binds `127.0.0.1`
  (`SENTINEL_API_HOST` overrides) and reloads only in development.
- Rate-limit buckets were kept for every client address forever; refilled buckets are now
  pruned past 10,000 tracked clients.
- The dashboard's ffuf `wordlist`/`threads` and nuclei `tags` options were accepted but
  ignored. Tool runs launched from the dashboard are also bound to the target host.
- The API background scan logged the module count as `vulns_found`.
- Package metadata said MIT; it now names the dual-tier license.
- Three test files replaced `aiohttp` in `sys.modules` with a mock at import time, which
  leaked into every later test. The stubs are gone.
- SARIF export crashed on any scan with an attack chain: the chain analyzer stores evidence
  as a list of steps and the formatter called `.get` on it. String evidence (banners) failed
  the same way. Non-dict evidence is now wrapped as `{"details": ...}`.
- SARIF results all carried `ruleIndex: 0`, so GitHub code scanning linked every alert to
  the first rule. Each result now points at its own rule.
- SARIF results from `ScanEngine.export_results` showed `module: "Unknown"` (the engine
  uses `module_name`), the formatter wrote a private `_module` key into the caller's scan
  data, and timestamps had no timezone. All three are fixed.
- The MITRE mapper sent findings with no `type` to whichever technique list came first in
  its table instead of the generic `T1190` fallback.

### Added

- **Bug bounty program scope** (`core/programs.py`, `sentinel-program`). Programs live in
  `config/programs/*.yml`; `add`, `list`, `show`, `check` and `scan` cover the workflow.
  `check` exits non-zero out of scope, and `scan` drops findings whose evidence URL falls
  outside the program. Exclusions beat wildcards, and required headers are sent on every
  request.
- **Six bounty-class modules** (registry now 62):
  `subdomain_takeover` (14 service fingerprints + dangling CNAME), `idor_scanner`
  (object-swap stability check), `blind_xss` (OOB), `cache_poisoning` (unkeyed header
  surviving a headerless request), `oauth_scanner` (redirect_uri, state, implicit flow,
  PKCE), `email_security` (SPF/DMARC/DKIM/MX grading).
- **`bounty_recon_to_report` playbook** (4 stages, 22 modules) and the `bounty_full`
  profile (15 modules). `docs/BUG_BOUNTY.md` documents the workflow and the oracle each
  finding carries.
- `pyyaml` is now a declared dependency (program files are YAML).
- `scripts/bugcrowd_reports.py` builds a per-program recon report from the public
  engagement brief (scope, technologies, exclusions, VRT rules) plus live HTTP/DNS
  observations, and a prioritised test plan naming the module that proves each class.
  Output goes to `Bugcrowd/`, which is gitignored: engagement notes, not source.

### Fixed (found while running the engines against a rate-limited host)

- **HTTP 429 stopped a scan.** The retry path never read the response body, so each
  retry leaked a connection until the pool was exhausted and every later request
  failed; `Retry-After` was ignored and the response was lost after the last attempt.
  The body is now read, `Retry-After` is honoured (capped at 30 s), and the final
  throttled response is returned instead of discarded. `retry_count` is in the stats.
- **CRLF body reflection was reported as CRLF injection.** The marker is part of the
  payload, so any page that echoes input "reflected" it. Only a marker that lands in a
  response header counts now, and the module's status follows its findings.
- **`javascript:` URI in a `value=""` attribute counted as XSS.** A javascript: URI
  only fires in a URL-bearing attribute (`href`, `src`, `action`, ...). The proof now
  reads the attribute name, which removes a false positive on Rails form re-rendering.
- **Email posture checked the host, not the registrable domain.** `www.nubank.com.br`
  reported "no SPF/DMARC" while the records sit on `nubank.com.br`.
- **One slow host could stall a scan.** Engines now take a per-module wall-clock budget
  (`scanner.module_budget_seconds`, default 45 s) and stop opening new inputs when it is
  spent, instead of probing every input with every vector regardless of time.

### Fixed

- `injection._deep_set` returned the inner dict, so a nested JSON body lost every other
  key on each request.
- `lfi_rfi_scanner` ignored the proof verdict and reported every vector it tried.

### Added (previous round)

- **Payload library v2** (`core/payload_library.py`, `data/payloads/*.json`). 206 vectors
  across 10 categories, each declaring the oracle that proves it. Adding a WAF bypass or a
  new dialect is now a JSON edit, not a code change. `sentinel-payload list|stats|guide`
  expose the library; `/api/payloads` gained `tag`/`search` filters and a `stats` route.
- **Proof engine** (`core/proof.py`). Every oracle now compares against a baseline:
  reflection context classification (HTML vs attribute vs script vs comment vs URL),
  boolean TRUE/FALSE pairs with a gap comparison, control-normalised timing, UNION marker
  confirmation, and an echo guard that rejects a marker which only arrived inside the
  payload's own reflection.
- **Injection surface model** (`core/injection.py`). Query, form, multipart, JSON (nested,
  discovered from inline `fetch`/`axios` calls), header, cookie and path inputs, all as one
  `InjectionPoint`. OpenAPI 3 / Swagger 2 documents are read when the target publishes one.
- **OOB session** (`core/oob.py`) for blind proof via a callback host
  (`SENTINEL_OOB_BASE_URL`). Unset means OOB vectors are skipped, never faked.
- **New modules**: `nosqli_scanner`, `crlf_scanner`, `mass_assignment`, `request_smuggling`.
  Registry is now 56 modules (20 defensive, 36 offensive).
- **Authenticated scanning**: `SERVER`/CLI `--cookie`, `--bearer`, `--header`, and
  `ScannerEngine(auth_headers=, auth_cookies=)`.
- **Crawl**: `--no-crawl` disables following same-host links; crawling is on by default so
  POST endpoints and JSON APIs are reachable at all.
- `injection` CLI profile and matching `sentinel-redteam -p injection`.

### Changed

- `web/app.py` (1,400 lines) is split into `security.py` (auth, Host/Origin guard, CSP),
  `state.py`, `schemas.py`, `tasks.py` and ten routers under `web/routes/`. Routes,
  their order, the middleware chain and the OpenAPI document are unchanged, and the old
  import paths (`sentinel_dast.web.app.app`, `scan_manager`, `resolve_tool_wordlist`, ...)
  still work.
- SQLi, XSS, command injection, LFI/RFI, SSRF, SSTI and XXE engines were rewritten around
  the proof oracles. Detail per engine:
  - SQLi: error, boolean, time and UNION oracles; DBMS fingerprint from the error text.
  - XSS: sink classification; a reflected vector in a JS string or comment is no longer
    reported as XSS.
  - Command injection: output/timing/OOB oracles across Unix and Windows.
  - LFI: PHP wrappers (filter, data, phar, zip, expect), traversal encodings, RFI.
  - SSRF: cloud metadata with the headers those services require, IP-encoding bypasses.
  - SSTI: double-arithmetic fingerprint, then engine-specific RCE.
  - XXE: endpoint probing (a POST must actually accept XML), OOB blind DTD.
- `core/payloads/*.py` static lists are gone; `payload_manager` is now a read-only view.
- `SQLErrorSignature` moved to `core/db_errors.py` with a 60-signature table.

- Duplicate findings for one vector proven on several inputs are collapsed.

## [6.1.0] - 2026-12-05

### Fixed

- **GitHub Action could pass a scan that never ran.** It called the CLI with flags that did not
  exist, read a summary key the CLI never wrote, and treated an unreadable result as zero
  findings. The scan step now fails closed: a non-zero exit or a missing summary fails the job.
- **Action script injection.** The input validation step interpolated `${{ inputs.* }}` directly
  into bash. All inputs now reach the scripts as environment variables, and scan arguments are
  passed as a bash array.
- The Action installed requirements and ran `scanner.py` from the caller's workspace instead of
  the action's own directory, so it only worked inside this repository.
- `--profile recon|api|config` on the main CLI exited with "Unknown profile". Both CLIs now share
  one profile table, with a test that every profile resolves to registered modules.

### Added

- CLI flags `--output-file`, `--json-summary` and `--rate-limit`, used by the Action.
- `sentinel` console script (the old `scanner` name still works).
- Turkish README at `docs/README.tr.md`; the main README is now English only, with Action usage,
  CLI reference and project layout.

### Changed

- **Package layout.** The code moved from a top-level `src` package to `src/sentinel_dast`
  (standard src layout). Imports change from `src.core...` to `sentinel_dast.core...`. The
  distribution is now `sentinel-dast`, since `sentinel` is taken on PyPI and installing a
  package literally named `src` would collide with other projects.
- The version is defined once in `sentinel_dast/_version.py` instead of hard-coded in reports,
  the API and the banner.
- Action: an empty `modules` input runs the `bounty` profile (it defaulted to `all`). Setting
  `auth_type` fails the step, since authenticated scans are not wired to the CLI yet.
- Development status classifier set to Beta.

### Removed (cleanup before this release)

- Dropped modules that reported attacks they did not perform: webshell upload,
  SQLi exploitation, hash cracking, stealth, evasion, post-exploitation,
  persistence, exfiltration, C2, and social engineering.
- Removed the interactive payload browser and the APT-named scan profiles.
- Removed the deployment guide, design notes, and hand-maintained API/architecture essays.
  The API is the OpenAPI document served by the app.

### Changed (cleanup before this release)

- A scan requests only the target host, unless `--scope` names more domains.
- Non-interactive scans use the `bounty` profile. Module ids in that profile match the registry.
- Header, robots.txt, and security.txt checks require the response they claim to have seen.
  A missing sitemap is not a finding. A robots path is a finding only when it answers HTTP 200
  without a login form. HTML returned at `security.txt` is not a policy file.
- Stated finding severity is kept. The CVSS table no longer replaces it.
- The web console selects the bounty modules by default and shows the loaded module count.

### Changed (toolchain)

- Unified the toolchain on **Ruff + Poetry**. CI no longer uses flake8; it now runs
  ruff, black, a Python 3.10/3.11/3.12 test matrix, and advisory mypy/bandit/pip-audit.
- `requirements.txt` is now a documented runtime-only file; the misleading
  "synced with pyproject" claim and the unused `uvloop` / dev-tool entries were removed.
- Reformatted the entire codebase with black (120-col) so `black --check` passes.
- Fixed all enforced ruff findings in `src/` and `tests/`; remaining ignores are
  documented in `pyproject.toml` with per-rule rationale.

### Fixed

- Replaced deprecated `datetime.utcnow()` with timezone-aware `datetime.now(UTC)`
  across the core and tests (Python 3.12 compatibility).
- Added exception chaining (`raise ... from e`) where it was missing.
- Corrected a stale module count in the scanner-engine docstring.
- Removed a dead `selenium.*` mypy override and the obsolete `version:` key in
  `docker-compose.yml`; replaced the broken `types-all` pre-commit dependency and
  bumped the ruff pre-commit hook to match `pyproject`.

### Added

- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`.
- GitHub issue / pull-request templates and a Dependabot configuration.

## [6.0.0]

### Added

- Red Team + Blue Team platform: 57 lazily-loaded scanning modules with full
  OWASP Top 10 (2025) coverage.
- Campaign management with scope enforcement, MITRE ATT&CK phase tracking, and
  role-based team collaboration.
- Out-of-band (OOB) callback listener for blind SSRF / XXE / OAST verification.
- Blue Team tooling: IOC checker, hardening analyzer, incident tracker.
- Reporting in JSON, HTML, Markdown, SARIF, and MITRE ATT&CK-mapped formats,
  with CVSS v3.1 + v4.0 scoring and AI executive summaries.
- FastAPI REST API (v1) with JWT + RBAC, PostgreSQL/SQLite via async SQLAlchemy,
  Redis caching, Celery task queue, Prometheus metrics, and OpenTelemetry tracing.

[Unreleased]: https://github.com/halilberkayy/SENTINEL/compare/v6.0.0...HEAD
[6.0.0]: https://github.com/halilberkayy/SENTINEL/releases/tag/v6.0.0
