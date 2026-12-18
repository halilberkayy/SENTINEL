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
- A required header cannot be one that decides routing, framing, client address or
  identity (`Host`, `Content-Length`, `Transfer-Encoding`, `Cookie`, `Authorization`,
  `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Original-*`, `Proxy-*`, method overrides),
  and a value cannot contain a line break.

### IP ranges and rate limits

Scope `ips` and `exclusions` take addresses, CIDR blocks and dash ranges
(`10.0.0.1-10.0.0.50`, stored as the CIDR blocks that cover it). Excluded ranges are
checked twice: when a target is checked, and again when a connection is opened, against
every address the host name resolves to. A host that resolves into an excluded range gets
no traffic even if its name is in scope. IPv6 forms of an IPv4 address (`::ffff:10.0.0.1`,
6to4, Teredo) count as that address. A value written as an address or range that does not
parse (`10.0.0.0/33`) is refused rather than read as a host name.

```yaml
rate_limit: 5          # requests per second, every attempt and redirect hop included
```

`program scan` lowers the scan's rate to the program's limit. Modules that open their
own connections (port and protocol scanners, the recursive crawler, nmap, gobuster,
nikto, nuclei, ffuf) are skipped in a program scan, because the program's exclusions,
redirect checks and rate limit live in the shared HTTP client and never see their
traffic. No built-in profile includes them.

### Import the scope instead of typing it

```bash
# HackerOne Hacker API (HACKERONE_API_USERNAME, HACKERONE_API_TOKEN)
sentinel-program import-scope --id acme --handle acme

# Intigriti Researcher API (INTIGRITI_API_TOKEN, a personal access token)
sentinel-program import-scope --id acme --intigriti acme

# Bugcrowd Hacker API (BUGCROWD_API_TOKEN, scope read:engagement_list); EU accounts add
# --bugcrowd-region eu
sentinel-program import-scope --id acme --bugcrowd acme-bb

# A HackerOne scope CSV, or a text list for YesWeHack and others
sentinel-program import-scope --id acme --platform yeswehack --file targets.txt --brief brief.txt
```

A text list holds one target per line, with `-` or `!` in front of an exclusion. `--brief`
reads the program's rules text: a rate limit ("5 requests per second", "300 rpm") and
required `X-` headers. An import applies only `User-Agent` and identification headers
(`X-Bug-Bounty`, `X-HackerOne-*`, `X-Intigriti-*`, `X-Program-Id` and the like) on its own;
any other header it finds is listed in the notes for you to add by hand, since a header
such as `X-Real-IP` can change what a proxy trusts. A header whose value is a placeholder
(`X-Bug-Bounty: <username>`) also goes into the notes for you to fill in.

The Intigriti import follows the shapes of Intigriti's own scope importer. Only a known
tier (`Tier 1` to `Tier 5`, `No Bounty`) is in scope; `Out Of Scope`, a missing tier or one
SENTINEL does not know is imported as an exclusion and named in the notes. The program's
required User-Agent and request header come from its testing requirements. Intigriti
marks this API as beta, and it was tested against recorded response shapes, not a live
token.

The Bugcrowd import follows the Hacker API v1 OpenAPI spec Bugcrowd published on
2026-12-03. Pass the engagement code, its name or its id. The token goes in as copied from
the API credentials page (`Token <id>:<secret>`); US and EU tokens only work on their own
platform. `website`, `api` and `ip_address` targets become scope, `out_of_scope` entries
become exclusions, and the descriptions of targets and groups plus the brief feed the rate
limit and header rules. VRT exclusions, safe harbor and an engagement that is not running
go into the notes. While an engagement is paused Bugcrowd returns target names as
`REDACTED`, and the import stops instead of saving a scope with its exclusions missing.
Bugcrowd is rolling the API out to accounts gradually, and this import was tested against
the spec's response shapes, not a live token.

Every import refuses to save when an out-of-scope asset cannot be written as an
exclusion, since dropping it would widen what a wildcard allows. Mobile apps, source code
and other assets SENTINEL cannot test are listed in the notes. Read the file against the
program page before scanning: the platform is the authority.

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

`program scan` does four things a plain scan does not:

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

- `oob`: the target called us. Quote the source IP and timestamp.
- `object_swap` (IDOR): two ids render different, stable objects. Confirm ownership with a
  second account before submitting.
- `service_fingerprint` (takeover): the third party served its unclaimed-name page.
- `cache_survival`: a poisoned header survived a request that did not carry it.
- `redirect_followed` (OAuth): the authorisation server redirected to the attacker host.
- `boolean_pair`, `time_delay`, `column_count` (injection): include the pair/timing table
  from `evidence` in the report; triagers accept it faster than a screenshot.
