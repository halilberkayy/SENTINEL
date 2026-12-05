# Changelog

All notable changes to SENTINEL are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
