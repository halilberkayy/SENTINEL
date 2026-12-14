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

Measured on 2026-12-13 on macOS, Python 3.10.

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

Recall 8/8, false positives 0/8. A full run takes about two minutes; SQLi and open
redirect account for most of it.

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
| Local File Inclusion (relative traversal to /etc/passwd) | path_traversal | yes | yes | yes |
| Open Redirect (direct URL) | open_redirect | yes | yes | yes |
| Server-Side Template Injection | ssti | yes | yes | yes |
| SSTI escalated to remote code execution | ssti | yes | yes | yes |

7 of 7 observable proven attacks detected. CORS and missing-header findings (18) are
response-side and cannot show up in an access log, so they are listed as not observable
instead of counted as misses.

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

## What this does not measure

- Only eight vulnerability classes are scored. SSRF, XXE, NoSQL injection,
  deserialization, request smuggling and CRLF have no lab case yet. The lab also serves a
  CSRF-protected login, two users and `/vuln/invoice` / `/safe/invoice`; the unit tests use
  them for form login, `bola_scanner` (found on the vulnerable twin, clean on the safe one)
  and surface import, but they are not part of the scored table.
- One lab, one implementation per flaw. Real applications sit behind frameworks, WAFs
  and odd encodings; a 100% here is a floor check, not a recall figure for the wild.
- Detection in the purple loop is emulated in Python (substring match for Sigma, Python
  `re` for ModSecurity, the chained open-redirect rule as a per-argument check). It is not
  a run of Splunk, Elastic or ModSecurity itself.
- No comparison against third-party labs (Juice Shop, DVWA, WebGoat). Those need Docker;
  running them is a manual step.
