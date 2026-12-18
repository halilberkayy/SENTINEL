# Detection benchmark and Purple Team loop

`scripts/benchmark.py` starts a deliberately vulnerable lab (`benchmarks/lab_app.py`) on
`127.0.0.1`, runs each module against a vulnerable endpoint and against a safe twin of
the same feature, then replays the lab's access log through the Blue Team detectors.

```bash
python scripts/benchmark.py                                 # all cases
python scripts/benchmark.py --cases sqli,redirect           # a subset
python scripts/benchmark.py --json out.json --markdown out.md --min-recall 0.85 --max-false-positives 0
```

CI runs it on every push and pull request (job "Detection benchmark (lab)"). Recall
below 85% or any finding on a safe twin fails the build. The table lands in the job
summary.

## How it scores

- **True positive**: the module reports a finding of the expected kind on `/vuln/<case>`.
- **False negative**: it stays silent there.
- **False positive**: it reports one on `/safe/<case>`, where the same parameter exists
  but the code is written correctly (escaping, parameterised SQL, argument lists,
  allow-lists, a fixed template).

The flaws are real code paths (SQLite string concatenation, `sh -c`, an unchecked file
join, a Jinja2 template built from input). Nothing in the lab looks for scanner payloads.
Offensive modules need a license; the script signs a throwaway one for `127.0.0.1`
with a key generated for the run, so no real license is read.

## Results

Measured on 2026-12-15 on macOS, Python 3.10; CI repeats it on Ubuntu with Python 3.12.

| Case | Module | Vulnerable endpoint | Safe twin | Finding types |
|------|--------|---------------------|-----------|---------------|
| xss | `xss_scanner` | detected | clean | xss_reflected |
| sqli | `sqli_scanner` | detected | clean | sql_injection |
| cmd | `cmd_injection` | detected | clean | cmd_injection |
| lfi | `lfi_scanner` | detected | clean | lfi |
| redirect | `open_redirect` | detected | clean | open_redirect |
| ssti | `ssti_scanner` | detected | clean | ssti, ssti_rce |
| cors | `cors_scanner` | detected | clean | cors_preflight_reflection, cors_reflection_credentials |
| headers | `headers_scanner` | detected | clean | missing_header |
| ssrf | `ssrf_scanner` | detected | clean | ssrf |
| xxe | `xxe_scanner` | detected | clean | xxe |
| nosqli | `nosqli_scanner` | detected | clean | nosql_injection |
| crlf | `crlf_scanner` | detected | clean | crlf_injection |

Recall 100% (12/12), false positives 0/12.

Twelve classes: the first eight, then SSRF, XXE, NoSQL injection and CRLF injection, each
with a real flaw (an unchecked `urlopen`, an XML parser with external entities on, a
Mongo-style `$ne` matcher, a header built from input) and a safe twin.

### What the first run found

The first run scored 7/8. `open_redirect` passed httpx's `follow_redirects=False` to
the aiohttp client, which rejects that keyword, so every probe raised and the module
reported "Secure" on any target. With the keyword fixed it still missed 7 runs out of
10: it picked the parameters to test from a `set`, whose order follows the process hash
seed, and the target's own `next` parameter often fell outside the first ten. Both are
fixed; the module now tests the URL's parameters first, in order.

## Purple loop

For each proven finding, the request carrying the winning payload is looked up in the
lab's access log and checked against the access-log analyzer, the generated Sigma rule
(its `cs-uri-query|contains` keywords) and the generated ModSecurity rule.

| Finding | Category | Log analyzer | Sigma | ModSecurity |
|---------|----------|--------------|-------|-------------|
| Reflected XSS in query parameter 'q' | xss | yes | yes | yes |
| Error-based SQL Injection (SQLITE) | sqli | yes | yes | yes |
| OS Command Injection (output returned) | cmd_injection | yes | yes | yes |
| Local File Inclusion (Relative traversal to /etc/passwd) | path_traversal | yes | yes | yes |
| Open Redirect Vulnerability (Direct URL) | open_redirect | yes | yes | yes |
| Server-Side Template Injection | ssti | yes | yes | yes |
| SSTI escalated to remote code execution | ssti | yes | yes | yes |
| SSRF to internal resource (file:// scheme accepted) | ssrf | yes | yes | yes |
| NoSQL Injection (operator accepted) | nosqli | yes | yes | yes |
| CRLF injection into a response header (CRLF into a response header) | crlf | yes | yes | yes |

10 of 10 observable proven attacks detected. The XXE payload travels in the POST body,
which an access log does not record, so it is not observable here (the live WAF check
below does see it). CORS and missing-header findings (18) are response-side and are
listed as not observable instead of counted as misses.

The first run detected 3 of 7. The gaps it showed, and what changed:

- The error-based SQLi payload (`' AND EXTRACTVALUE(...)-- -`) matched no SQLi signature.
  Signatures now cover `EXTRACTVALUE`, `UPDATEXML`, `PG_SLEEP`, quote-plus-`AND`/`OR`,
  sub-selects and comment terminators after a quote.
- SSTI had no signature at all, and the SSTI-to-RCE finding was filed under command
  injection, whose signatures cannot match `{{ ... }}`. There is now an `ssti` category
  in the log analyzer, the Sigma templates and the ModSecurity rules.
- Open redirect had no signature. The new one flags an absolute URL in a redirect-style
  parameter. Normal flows do that too (return URLs, OAuth `redirect_uri`), so it is
  `low` severity and `analyze_access_logs(..., redirect_allow_hosts=[...])` drops
  redirects to the site's own hosts.

The new signatures are tested against a corpus of normal requests (searches with
quotes, "select ... from" as English, slugs with `--`, relative return URLs), which
must raise no alert.

Sigma output is now validated too: every generated rule is parsed and checked for the
fields converters need. That check caught `status: production`, which is not a Sigma
status (rules now say `stable`), and keywords containing a quote that would have
produced broken YAML.

## Using the loop on a real engagement

```bash
sentinel-purple --scan output/scan.json --log /var/log/nginx/access.log --markdown purple.md
```

or `POST /api/v1/blueteam/purple/evaluate` with `log_text` and either `findings` or a
stored `scan_id`. Use the target's log for the same time window as the scan.

## Live checks against the real engines

The purple loop above emulates each detector in Python. These scripts run the generated
rules in the real software, in Docker, bound to 127.0.0.1. CI runs all of them.

### ModSecurity v3 with OWASP CRS (`scripts/waf_live_check.py`)

The proven payloads from the benchmark and twelve ordinary requests go through
`owasp/modsecurity-crs:nginx` twice: once with SENTINEL's rules alone (CRS anomaly
blocking switched off) and once with stock CRS at paranoia level 1.

| Request | Kind | sentinel | crs |
|---|---|---|---|
| xss: <script>alert(1)</script> | attack | blocked (403) | blocked (403) |
| sqli: ' AND EXTRACTVALUE(1,CONCAT(0x5c,(SELECT version())))-- - | attack | blocked (403) | blocked (403) |
| cmd_injection: ;id | attack | blocked (403) | passed (200) |
| path_traversal: ../../../../../../../../etc/passwd | attack | blocked (403) | blocked (403) |
| open_redirect: https://evil.com | attack | blocked (403) | passed (302) |
| ssti: {{7*7}} | attack | blocked (403) | blocked (403) |
| ssti: {{ lipsum.__globals__['os'].popen('id').read() }} | attack | blocked (403) | blocked (403) |
| ssrf: file:///etc/passwd | attack | blocked (403) | blocked (403) |
| xxe: <?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTIT | attack | blocked (403) | passed (200) |
| nosqli: {"$ne": null} | attack | blocked (403) | blocked (403) |
| crlf: %0d%0aSentinel-Probe:%20crlf-ok | attack | blocked (403) | passed (200) |
| search | benign | passed (200) | passed (200) |
| apostrophe in a name | benign | passed (200) | passed (200) |
| numeric id | benign | passed (200) | passed (200) |
| relative redirect | benign | passed (302) | passed (302) |
| document name | benign | passed (200) | passed (200) |
| host name | benign | passed (200) | passed (200) |
| person name | benign | passed (200) | passed (200) |
| language code | benign | passed (200) | passed (200) |
| user lookup | benign | passed (200) | passed (200) |
| price with a dollar sign | benign | passed (200) | passed (200) |
| feed URL in a url parameter | benign | blocked (403) | passed (200) |
| plain XML body | benign | passed (200) | passed (200) |

- **sentinel**: attacks blocked 11/11, benign requests passed 11/12, rules loaded without errors: yes
- **crs**: attacks blocked 7/11, benign requests passed 12/12, rules loaded without errors: yes

The one ordinary request SENTINEL's rules block is an absolute feed URL in a `url`
parameter: the open-redirect rule cannot tell a redirect target from a fetched URL by
name alone. Stock CRS misses `;id`, the open redirect, XXE in the body and CRLF in a
query string at PL1. The first run of this check found that ModSecurity refused to load
the generated rules at all (`severity:'HIGH'` is not a syslog level) and that XXE had no
rule.

### Elasticsearch and Sigma (`scripts/siem_live_check.py`)

Findings go through `export_findings` into the default data stream and are read back;
a wrong API key must be reported. Then the lab receives the proven payloads and the
same ordinary requests through aiohttp, its raw access log is indexed, and every
generated Sigma rule is compiled by pySigma's Elasticsearch backend
(`cs-uri-query` mapped to `url.query`) and run as a query.

Elasticsearch 9.5.7.

- Export: sent 2, read back 2, wrong key: failed (HTTP 401), data stream logs-sentinel.findings-default
- Sigma (pySigma, Lucene): attacks detected 10/10, ordinary requests flagged 1/11

| Request | Kind | Logged query | Matching rules |
|---|---|---|---|
| xss: <script>alert(1)</script> | attack | `q=%3Cscript%3Ealert(1)%3C/script%3E` | xss |
| sqli: ' AND EXTRACTVALUE(1,CONCAT(0x5c,(SELECT version() | attack | `id='+AND+EXTRACTVALUE(1,CONCAT(0x5c,(SELECT+version())))--+-` | sqli |
| cmd_injection: ;id | attack | `host=%3Bid` | cmd_injection |
| path_traversal: ../../../../../../../../etc/passwd | attack | `file=../../../../../../../../etc/passwd` | path_traversal |
| open_redirect: https://evil.com | attack | `next=https://evil.com` | open_redirect |
| ssti: {{7*7}} | attack | `name=%7B%7B7*7%7D%7D` | ssti |
| ssti: {{ lipsum.__globals__['os'].popen('id').read() }} | attack | `name=%7B%7B+lipsum.__globals__%5B'os'%5D.popen('id').read()+%7D%7D` | ssti |
| ssrf: file:///etc/passwd | attack | `url=file:///etc/passwd` | path_traversal, ssrf |
| nosqli: {"$ne": null} | attack | `user=%7B%22$ne%22:+null%7D` | nosqli |
| crlf: %0d%0aSentinel-Probe:%20crlf-ok | attack | `lang=%0D%0ASentinel-Probe:%20crlf-ok` | crlf |
| search | benign | `q=laptop+bag` | - |
| apostrophe in a name | benign | `q=O'Reilly+books` | - |
| numeric id | benign | `id=42` | - |
| relative redirect | benign | `next=/account` | - |
| document name | benign | `file=about.txt` | - |
| host name | benign | `host=example.com` | - |
| person name | benign | `name=Ada+Lovelace` | - |
| language code | benign | `lang=en-US` | - |
| user lookup | benign | `user=alice` | - |
| price with a dollar sign | benign | `q=under+$50` | - |
| feed URL | benign | `url=https://feeds.lab.test/news.xml` | open_redirect |

The Lucene backend compiles Sigma `contains` into a case-sensitive wildcard on a keyword
field, and aiohttp logs `%0D%0A`; the CRLF rule listed `%0d` only and missed. Keywords
now carry both spellings of every percent escape, and the purple loop's Sigma emulation
is case-sensitive to match.

### Wazuh (`scripts/wazuh_live_check.py`, `deploy/wazuh/sentinel_rules.xml`)

Wazuh manager v4.14.11, `wazuh-logtest -U`: 8/8 cases as expected.

| Event | Expected rule / level | Rule fired | Result |
|---|---|---|---|
| critical finding | 100501 / 13 | 100501 | ok |
| high finding | 100502 / 10 | 100502 | ok |
| medium finding | 100503 / 7 | 100503 | ok |
| low finding | 100504 / 4 | 100504 | ok |
| info finding | 100505 / 2 | 100505 | ok |
| high finding already seen by the monitor | 100502 / 10 | 100502 | ok |
| high finding new since the last monitor run | 100509 / 12 | 100509 | ok |
| critical finding new since the last monitor run | 100509 / 12 | 100509 | ok |

## Recall on third-party vulnerable apps (`scripts/realapp_check.py`)

The lab is small and written alongside the scanner. OWASP Juice Shop and DVWA are not.
Each case points one module at an endpoint whose weakness the app documents; DVWA runs at
security level "low" with a session the script opens itself.

**juice-shop** (`bkimminich/juice-shop:v20.5.0`): 7/7 documented weaknesses reported.

| Case | Module | Endpoint | Documented as | Reported | Finding types |
|---|---|---|---|---|---|
| sqli | sqli_scanner | `/rest/products/search?q=apple` | challenge: Union SQL Injection | yes | sql_injection |
| error disclosure | exception_scanner | `/rest/products/search?q=apple` | challenge: Error Handling | yes | information_disclosure |
| open redirect | open_redirect | `/redirect?to=https://github.com/juice-shop/juice-shop` | challenge: Allowlist Bypass | yes | open_redirect |
| cors | cors_scanner | `/api/Products` | Access-Control-Allow-Origin: * on the API | yes | cors_dangerous_methods |
| headers | headers_scanner | `/` | no Content-Security-Policy | yes | missing_header |
| directory listing | directory_scanner | `/` | challenge: Confidential Document (/ftp) | yes | directory_listing |
| exposed metrics | directory_scanner | `/` | challenge: Exposed Metrics (/metrics) | yes | exposed_metrics |

**dvwa** (`vulnerables/web-dvwa:latest`): 6/6 documented weaknesses reported.

| Case | Module | Endpoint | Documented as | Reported | Finding types |
|---|---|---|---|---|---|
| sqli | sqli_scanner | `/vulnerabilities/sqli/?id=1&Submit=Submit` | module: SQL Injection | yes | sql_injection |
| blind sqli | sqli_scanner | `/vulnerabilities/sqli_blind/?id=1&Submit=Submit` | module: SQL Injection (Blind) | yes | sqli_blind |
| reflected xss | xss_scanner | `/vulnerabilities/xss_r/?name=guest` | module: XSS (Reflected) | yes | xss_reflected |
| file inclusion | lfi_scanner | `/vulnerabilities/fi/?page=include.php` | module: File Inclusion | yes | lfi |
| command injection | cmd_injection | `/vulnerabilities/exec/` | module: Command Injection (POST form) | yes | cmd_injection |
| csrf | csrf_scanner | `/vulnerabilities/csrf/` | module: CSRF | yes | csrf |

The first run scored 3/7 on Juice Shop and 4/6 on DVWA. What it exposed:

- A payload was appended as a second copy of a parameter the URL already had
  (`?to=a&to=PAYLOAD`). Starlette, which serves the lab, reads the last value, so the
  lab never showed it; Flask and Django read the first (the payload is never seen) and
  Express builds an array (a 500).
- Form requests left out the submit button, and PHP code that checks
  `isset($_POST['Submit'])` ignored every injected form.
- `exception_scanner` and `supply_chain_scanner` never read a response body.
- `open_redirect` had no payload built from the trusted URL the parameter already
  carries, `directory_scanner` lost `/ftp` and `/metrics` among the 200 fallback pages
  of a single-page app, and `csrf_scanner` looked at POST forms only.

### From the home page (`--discovery`)

The table above aims each module at its endpoint. `--discovery` asks the harder question:
one crawl scan per app that starts at the home page (`/` for Juice Shop, `/index.php` for
DVWA with the session), runs the same modules with the default 45-second module budget,
and counts a case only when a finding of the right type names the documented endpoint.
Site-wide cases (headers, `/ftp`, `/metrics`) count on any matching finding, and the CORS
case counts on any `/api/` route because Juice Shop sends `Access-Control-Allow-Origin: *`
on the whole API. For DVWA the script keeps the crawl away from logout, setup, the
security level and the password change.

**juice-shop** (`bkimminich/juice-shop:v20.5.0`): 6/7 documented weaknesses found from the home page.

| Case | Module | Endpoint | Documented as | Reported | Finding types |
|---|---|---|---|---|---|
| sqli | sqli_scanner | `/rest/products/search?q=apple` | challenge: Union SQL Injection | **no** | - |
| error disclosure | exception_scanner | `/rest/products/search?q=apple` | challenge: Error Handling | yes | information_disclosure |
| open redirect | open_redirect | `/redirect?to=https://github.com/juice-shop/juice-shop` | challenge: Allowlist Bypass | yes | open_redirect |
| cors | cors_scanner | `/api/Products` | Access-Control-Allow-Origin: * on the API | yes | cors_dangerous_methods |
| headers | headers_scanner | `/` | no Content-Security-Policy | yes | missing_header |
| directory listing | directory_scanner | `/` | challenge: Confidential Document (/ftp) | yes | directory_listing |
| exposed metrics | directory_scanner | `/` | challenge: Exposed Metrics (/metrics) | yes | exposed_metrics |

**dvwa** (`vulnerables/web-dvwa:latest`): 6/6 documented weaknesses found from the home page.

| Case | Module | Endpoint | Documented as | Reported | Finding types |
|---|---|---|---|---|---|
| sqli | sqli_scanner | `/vulnerabilities/sqli/?id=1&Submit=Submit` | module: SQL Injection | yes | sql_injection |
| blind sqli | sqli_scanner | `/vulnerabilities/sqli_blind/?id=1&Submit=Submit` | module: SQL Injection (Blind) | yes | sqli_blind |
| reflected xss | xss_scanner | `/vulnerabilities/xss_r/?name=guest` | module: XSS (Reflected) | yes | xss_reflected |
| file inclusion | lfi_scanner | `/vulnerabilities/fi/?page=include.php` | module: File Inclusion | yes | lfi |
| command injection | cmd_injection | `/vulnerabilities/exec/` | module: Command Injection (POST form) | yes | cmd_injection |
| csrf | csrf_scanner | `/vulnerabilities/csrf/` | module: CSRF | yes | csrf |

With `--module-budget 180` the Juice Shop SQL injection is found as well: 7/7 and 6/6,
in 131 and 93 seconds. At 45 seconds the scanner runs out of time on Juice Shop's twelve
SQL-shaped inputs before it reaches `q`. CI runs this step at the default budget and fails
below 75%.

The first discovery run scored 3/7 and 1/6. What it exposed:

- A GET form's fields were sent as a request body. PHP's `$_GET` never sees a body on a
  GET, so every payload aimed at a GET form (DVWA's SQL injection and XSS modules, and any
  search box) was lost. This hit targeted scans of pages with GET forms too.
- The crawler stopped at 8 pages, cut each link at `?` (so `fi/?page=include.php` lost
  its only input) and started again in every module.
- A single-page app has no links in its HTML; its API routes sit in the script bundles.
- CORS, error disclosure, open redirect and CSRF tested only the URL they were given, and
  their findings did not record a URL, so a finding on a crawled page could not be placed.

## What this does not measure

- Twelve classes in the lab and thirteen documented weaknesses across two third-party
  apps. Deserialization, request smuggling and business-logic flaws are not scored.
- The discovery run starts from the home page of two small apps with a known menu. A
  large site, routes built at runtime and pages behind multi-step flows are not measured,
  and the cases are the ones the targeted table already holds. Juice Shop's client-side
  (DOM) XSS is out of reach for a server-side scanner.
- No false-positive figure on the third-party apps: they have no safe twins.
- Splunk is not checked live (its container needs a licence acceptance).

