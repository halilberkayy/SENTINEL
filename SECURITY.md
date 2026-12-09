# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 6.1.x   | ✅        |
| < 6.1   | ❌        |

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately through GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Include:
   - Affected component (module, API endpoint, file path).
   - Reproduction steps or a proof of concept.
   - Impact assessment and, if known, a suggested fix.

### Response targets

| Stage | Target |
|-------|--------|
| Acknowledgement | within 72 hours |
| Triage + severity | within 7 days |
| Fix or mitigation plan | within 30 days (severity dependent) |

We will keep you updated through the advisory and credit you in the release notes unless you prefer to remain anonymous.

## Scope

In scope:

- Authentication / authorization bypass in the API or web UI.
- Injection, SSRF, or RCE in SENTINEL's own code (not the vulnerabilities it is designed to detect in targets).
- Secret leakage, insecure defaults, or sandbox escapes in the scanner engine.
- Supply chain issues in declared dependencies.

Out of scope:

- Findings produced *by* SENTINEL against third-party targets (report those to the target's owner).
- Results from scanning systems you are not authorized to test.
- Missing hardening on a deployment you control.

## Responsible use

SENTINEL sends HTTP requests to a host you name. Use it only on systems you are
allowed to test. Scanning anything else is not a vulnerability in SENTINEL.

## Security defaults

- **Local dashboard isolation:** `web_app.py` (`sentinel_dast.web.app`) binds to `127.0.0.1` by default. Non-loopback binding requires explicit opt-in (`--allow-remote` or `SENTINEL_WEB_ALLOW_REMOTE=true`) and fails closed unless `SENTINEL_WEB_AUTH_TOKEN` (at least 24 characters) or `SENTINEL_JWT_SECRET` / `JWT_SECRET_KEY` is configured for HTTP `/api/*` and WebSocket `/ws` endpoints.
- **Outbound AI data protection:** External AI providers are never contacted unless explicitly opted in (`SENTINEL_AI_OPT_IN=true` and `opt_in_external_ai=true` on `/api/ai/generate`). Before any outbound provider call, scan data passes through an allowlisted sanitizer (`sanitize_scan_data_for_ai`) that strips URL query strings/userinfo, secrets, raw HTTP headers, cookies, and raw evidence.

## Offline license revocation model

SENTINEL Licensed tokens (`SENTINEL-LIC-V1`) are verified offline using Ed25519 signatures and checked against a local JSON revocation list:

- **Revocation store:** `config/revoked_licenses.json` by default, or the path configured in `SENTINEL_REVOKED_LICENSES_FILE`. Running `sentinel-license revoke <LICENSE_ID>` appends the ID to this file on the issuing machine.
- **How offline installations receive updates:** Because verification is strictly offline, administrators must distribute the updated `revoked_licenses.json` out-of-band to target installations (for example, via configuration management, internal artifact repository, GitOps sync, or a refreshed container image).
- **When revocation takes effect:** `LicenseManager` reads the revocation file during license verification (each CLI invocation, API/dashboard license check, or offensive scan/module authorization check). Once the updated file is in place on a host, the revoked license is rejected on the next verification check.
- **Current limitation:** SENTINEL does **not** currently provide an online CRL/OCSP endpoint or automated push-distribution service for revocations. Until an updated `revoked_licenses.json` is deployed to an offline machine, that machine will continue honoring an unexpired token. For air-gapped or distributed teams, issue short-lived, domain-scoped licenses (`--days`, `--domain`) to bound exposure.
