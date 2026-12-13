# Bug bounty workflow

SENTINEL is built for authorized testing. A bounty program is the authorization, so the
program's scope lives in a file and every scan is checked against it before a request is
sent.

## 1. Record the program scope

Copy the fields from the program page into `config/programs/<id>.yml`:

```bash
sentinel-program add optus \
  --name "Optus Managed Bug Bounty" \
  --domain optus.com.au \
  --wildcard "*.optus.com.au" \
  --exclude status.optus.com.au \
  --reward 150-5000 \
  --platform bugcrowd \
  --header "X-Bug-Bounty: your-handle"
```

Or write the YAML directly:

```yaml
id: optus
name: Optus Managed Bug Bounty
platform: bugcrowd
reward: {min: 150, max: 5000, currency: USD}
scope:
  domains: [optus.com.au]
  wildcards: ["*.optus.com.au"]
exclusions:
  - status.optus.com.au
  - "*.internal.optus.com.au"
required_headers:
  X-Bug-Bounty: your-handle
```

Rules the loader enforces:

- Exclusions win over wildcards. A host in both is **out** of scope, and the reason says so.
- A wildcard `*.example.com` matches `example.com` itself and every subdomain.
- `example.com.evil.org` and `evilacme.com` do not match `acme.com` (no substring matching).
- Required headers are sent on every request, so the program's attribution header is never
  forgotten mid-scan.

## 2. Check before you scan

```bash
sentinel-program check optus https://app.optus.com.au/login   # exit 0, in scope
sentinel-program check optus https://status.optus.com.au      # exit 1, excluded
```

`check` exits non-zero for out-of-scope targets, which makes it usable in a script or a
pre-commit hook.

## 3. Scan inside the scope

```bash
# The bundled end-to-end playbook: surface -> injection -> logic -> OOB
sentinel-playbook run bounty_recon_to_report -u https://www.optus.com.au

# Or a profile-driven scan, with findings outside scope dropped from the report
sentinel-program scan optus -p injection --out-file reports/optus.json
```

`program scan` does three things a plain scan does not:

1. refuses an out-of-scope target up front (exit 2),
2. adds every in-scope domain as an allowed follow host,
3. checks every request against the program before it is sent, redirect hops included, so
   an excluded host gets no traffic even when a wildcard covers it,
4. drops any finding whose evidence URL is outside the program before writing the report,
   and says how many were dropped.

A redirect that crosses to another in-scope host loses the session cookie, the
`Authorization` header and the program's required headers on the way, so the identity
you scan with stays on the host it was issued for.

## What each bounty class maps to

| Bounty class | Module | Needs |
|---|---|---|
| Dangling DNS / subdomain takeover | `subdomain_takeover` | DNS only |
| Email spoofability (SPF/DMARC/DKIM) | `email_security` | DNS only |
| Broken access control / IDOR | `idor_scanner` | two ids; a second account to confirm ownership |
| Blind XSS (stored, admin view) | `blind_xss` | `SENTINEL_OOB_BASE_URL` |
| Cache poisoning | `cache_poisoning` | nothing |
| OAuth misconfiguration | `oauth_scanner` | an authorisation endpoint on the page |
| Injection (SQLi/NoSQLi/XSS/SSTI/LFI/SSRF/CRLF) | `sqli_scanner`, `nosqli_scanner`, `xss_scanner`, `ssti_scanner`, `lfi_scanner`, `ssrf_scanner`, `crlf_scanner` | a license |
| Request smuggling | `request_smuggling` | a license; review the candidate by hand |

## Profiles

| Profile | Modules | Use |
|---|---:|---|
| `bounty` | 10 | passive / cheap: headers, CORS, policy files, secrets, JWT, GraphQL |
| `bounty_full` | 15 | adds takeover, email posture, cache poisoning, OAuth, CRLF |
| `recon` | 9 | subdomains, takeover, email, robots, security.txt, WAF |
| `injection` | 10 | SQLi, NoSQLi, XSS, cmd, SSTI, LFI, XXE, SSRF, CRLF, deserialization |
| `api` | 6 | REST/GraphQL/JWT/rate-limit/auth |
| `config` | 7 | headers, misconfig, CORS, CSRF, policy, cloud |

## Blind checks need a callback host

Blind XSS, blind XXE, blind SSRF and OOB command injection cannot be proven without a host
that receives the callback. Point one at a tunnel that reaches the API callback route:

```bash
export SENTINEL_OOB_BASE_URL=https://<your-tunnel>/oob
```

With it unset, those vectors are **skipped** and the module says so, rather than reporting a
maybe. That is deliberate: a blind finding without a callback is a guess.

## Reading a finding

Every finding carries an `oracle` field saying how it was proven. The useful ones for a
report:

- `oob` — the target called us. Quote the source IP and timestamp.
- `object_swap` (IDOR) — two ids render different, stable objects. Confirm ownership with a
  second account before submitting.
- `service_fingerprint` (takeover) — the third party served its unclaimed-name page.
- `cache_survival` — a poisoned header survived a request that did not carry it.
- `redirect_followed` (OAuth) — the authorisation server redirected to the attacker host.
- `boolean_pair`, `time_delay`, `column_count` (injection) — include the pair/timing table
  from `evidence` in the report; triagers accept it faster than a screenshot.
