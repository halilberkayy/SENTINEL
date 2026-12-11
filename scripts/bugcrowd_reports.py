#!/usr/bin/env python3
"""
Generate per-program recon reports for Bugcrowd engagements.

Data path (all public, no login):
  /engagements.json?category=bug_bounty          -> program list, reward, slug
  /engagements/<slug>/changelog.json             -> published brief ids
  /engagements/<slug>/changelog/<id>.json        -> scope groups + targets + tags

Each report combines:
  * the program's own scope (targets, technologies, exclusions)
  * passive HTTP/DNS observations fetched live
  * a test plan mapping each observation to the SENTINEL module that proves it

Usage:
    python3 scripts/bugcrowd_reports.py --out Bugcrowd
    python3 scripts/bugcrowd_reports.py --out Bugcrowd --skip-probe   # scope only
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
BASE = "https://bugcrowd.com"
LIST_URL = f"{BASE}/engagements.json?category=bug_bounty&page={{page}}&sort_by=promoted&sort_direction=desc"
TIMEOUT = 12

# Programs with an official API surface pay well for API-class findings.
API_CATEGORY_HINTS = ("api", "api testing")


@dataclass
class Target:
    uri: str
    name: str
    category: str
    tags: list[str] = field(default_factory=list)
    group: str = "In Scope"


@dataclass
class Program:
    slug: str
    name: str
    tagline: str
    reward: str
    reward_min: int
    reward_max: int
    reward_unit: str
    platform_url: str
    expedited: bool
    tags: list[str] = field(default_factory=list)
    targets: list[Target] = field(default_factory=list)
    out_of_scope: list[Target] = field(default_factory=list)
    overview: str = ""
    credential_note: str = ""
    vrt_rules: str = ""


def fetch(url: str, accept: str = "application/json") -> str:
    # URLs are built from https:// constants and scope entries; no other scheme is used.
    req = urllib.request.Request(  # noqa: S310 - https only
        url, headers={"User-Agent": UA, "Accept": accept, "X-Requested-With": "XMLHttpRequest"}
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:  # noqa: S310
        raw = response.read()
        if response.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
        return raw.decode("utf-8", "replace")


def fetch_json(url: str):
    return json.loads(fetch(url))


# ── Collection ───────────────────────────────────────────────────────


def list_programs(pages: int = 1) -> list[dict]:
    items: list[dict] = []
    for page in range(1, pages + 1):
        try:
            data = fetch_json(LIST_URL.format(page=page))
        except Exception as exc:  # noqa: BLE001
            print(f"  ! listing page {page} failed: {exc}", file=sys.stderr)
            break
        batch = data.get("engagements") or []
        if not batch:
            break
        items.extend(batch)
    return items


def parse_reward(summary: str, min_reward: str, max_reward: str) -> tuple[int, int, str]:
    unit = "points" if "point" in (summary or "").lower() else "USD"

    def to_int(value: str) -> int:
        digits = re.sub(r"[^\d]", "", value or "")
        return int(digits) if digits else 0

    return to_int(min_reward), to_int(max_reward), unit


def strip_html(text: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", text or "", flags=re.S | re.I)
    text = re.sub(r"<li[^>]*>", "\n- ", text or "", flags=re.I)
    text = re.sub(r"</(p|div|h\d|li|tr)>", "\n", text, flags=re.I)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"&nbsp;", " ", text)
    text = re.sub(r"&amp;", "&", text)
    text = re.sub(r"&quot;", '"', text)
    text = re.sub(r"&#x27;|&#39;", "'", text)
    text = re.sub(r"&lt;", "<", text)
    text = re.sub(r"&gt;", ">", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def collect_program(entry: dict) -> Program | None:
    slug = (entry.get("briefUrl") or "").rsplit("/", 1)[-1]
    if not slug:
        return None

    reward_summary = (entry.get("rewardSummary") or {}) if isinstance(entry.get("rewardSummary"), dict) else {}
    reward_min, reward_max, unit = parse_reward(
        reward_summary.get("summary", ""),
        reward_summary.get("minReward", ""),
        reward_summary.get("maxReward", ""),
    )

    program = Program(
        slug=slug,
        name=(entry.get("name") or slug).strip(),
        tagline=(entry.get("tagline") or "").strip(),
        reward=reward_summary.get("summary") or "—",
        reward_min=reward_min,
        reward_max=reward_max,
        reward_unit=unit,
        platform_url=f"{BASE}/engagements/{slug}",
        expedited=(entry.get("badgeVariant") or "").lower() == "expedited",
        tags=[str(t) for t in (entry.get("tags") or []) if t],
    )

    try:
        changelogs = fetch_json(f"{BASE}/engagements/{slug}/changelog.json").get("changelogs") or []
    except Exception as exc:  # noqa: BLE001
        print(f"  ! {slug}: changelog list failed ({exc})", file=sys.stderr)
        return program
    if not changelogs:
        return program

    brief_id = changelogs[0]["id"]
    try:
        document = fetch_json(f"{BASE}/engagements/{slug}/changelog/{brief_id}.json")
    except Exception as exc:  # noqa: BLE001
        print(f"  ! {slug}: brief fetch failed ({exc})", file=sys.stderr)
        return program

    data = document.get("data") or {}
    brief = data.get("brief") or {}
    program.overview = strip_html(brief.get("targetsOverview") or "")
    program.credential_note = strip_html(json.dumps(data.get("resources") or "") if data.get("resources") else "")[:0]

    for group in data.get("scope") or []:
        group_name = (group.get("name") or "In Scope").strip()
        bucket = program.targets
        if "out" in group_name.lower():
            bucket = program.out_of_scope
        for target in group.get("targets") or []:
            # Programs describe a target either as a literal uri or, for wildcard /
            # templated scopes, as a URL in ``ipAddress`` with a {placeholder}.
            uri = (target.get("uri") or "").strip()
            template = (target.get("ipAddress") or "").strip()
            if not uri and template:
                uri = template
            if not uri:
                # Named-only targets (an app, a repository) still belong in the scope list.
                name_only = (target.get("name") or "").strip()
                if not name_only:
                    continue
                uri = f"({name_only})"
            bucket.append(
                Target(
                    uri=uri,
                    name=(target.get("name") or uri).strip(),
                    category=(target.get("category") or "unknown").strip(),
                    tags=[str(t.get("name")) for t in (target.get("tags") or []) if t.get("name")],
                    group=group_name,
                )
            )

    rules = data.get("vrtScopeRules") or []
    if rules:
        lines = []
        for rule in rules[:20]:
            cats = ", ".join(str(c) for c in (rule.get("vrtCategories") or []))
            kind = rule.get("exclusionType") or ""
            lines.append(f"- {kind or 'rule'}: {cats or 'all categories'}")
        program.vrt_rules = "\n".join(lines)
    return program


# ── Probing ──────────────────────────────────────────────────────────


@dataclass
class Observation:
    target: str
    status: int = 0
    elapsed: float = 0.0
    final_url: str = ""
    server: str = ""
    powered_by: str = ""
    content_type: str = ""
    cdn: str = ""
    csp: bool = False
    hsts: bool = False
    xfo: bool = False
    nosniff: bool = False
    referrer: str = ""
    permissions: bool = False
    cookies: list[str] = field(default_factory=list)
    cookies_missing_flags: list[str] = field(default_factory=list)
    cors_origin: str = ""
    cors_credentials: str = ""
    title: str = ""
    forms: int = 0
    error: str = ""
    ssl_error: bool = False
    redirect_chain: list[str] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.status != 0 and not self.error


def probe(uri: str) -> Observation:
    obs = Observation(target=uri)
    start = time.monotonic()
    try:
        req = urllib.request.Request(  # noqa: S310 - scope uris are http(s)
            uri,
            headers={
                "User-Agent": UA,
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            },
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:  # noqa: S310
            body = response.read(300_000)
            obs.elapsed = time.monotonic() - start
            obs.status = response.status
            obs.final_url = response.geturl()
            headers = {k.lower(): v for k, v in response.headers.items()}
            obs.server = headers.get("server", "")
            obs.powered_by = headers.get("x-powered-by", "")
            obs.content_type = headers.get("content-type", "").split(";")[0]
            for marker, name in (
                ("cf-ray", "Cloudflare"),
                ("x-vercel-id", "Vercel"),
                ("x-amz-cf-id", "CloudFront"),
                ("x-fastly", "Fastly"),
                ("x-akamai", "Akamai"),
                ("x-sucuri", "Sucuri"),
                ("x-cache", "CDN"),
            ):
                if marker in headers:
                    obs.cdn = name
                    break
            obs.csp = "content-security-policy" in headers
            obs.hsts = "strict-transport-security" in headers
            obs.xfo = "x-frame-options" in headers
            obs.nosniff = headers.get("x-content-type-options", "").lower() == "nosniff"
            obs.referrer = headers.get("referrer-policy", "")
            obs.permissions = "permissions-policy" in headers or "feature-policy" in headers
            obs.cors_origin = headers.get("access-control-allow-origin", "")
            obs.cors_credentials = headers.get("access-control-allow-credentials", "")
            raw_cookies = response.headers.get_all("Set-Cookie") or []
            for cookie in raw_cookies:
                pair = cookie.split(";", 1)[0]
                obs.cookies.append(pair)
                flags = cookie.lower()
                missing = [f for f in ("httponly", "samesite") if f not in flags]
                if uri.startswith("https://") and "secure" not in flags:
                    missing.append("secure")
                if missing:
                    name = pair.split("=", 1)[0]
                    obs.cookies_missing_flags.append(f"{name} (missing: {', '.join(missing)})")
            if obs.final_url and obs.final_url != uri:
                obs.redirect_chain = [uri, obs.final_url]
            if obs.content_type in ("text/html", "application/xhtml+xml"):
                text = body.decode("utf-8", "replace")
                match = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
                obs.title = re.sub(r"\s+", " ", match.group(1)).strip()[:120] if match else ""
                obs.forms = len(re.findall(r"<form\b", text, re.I))
        return obs
    except urllib.error.HTTPError as exc:
        obs.elapsed = time.monotonic() - start
        obs.status = exc.code
        obs.error = f"HTTP {exc.code}"
        return obs
    except urllib.error.URLError as exc:
        obs.elapsed = time.monotonic() - start
        obs.error = str(exc.reason)[:120]
        obs.ssl_error = "certificate" in obs.error.lower()
        return obs
    except TimeoutError:
        obs.elapsed = time.monotonic() - start
        obs.error = "timeout"
        return obs
    except Exception as exc:  # noqa: BLE001
        obs.elapsed = time.monotonic() - start
        obs.error = f"{type(exc).__name__}: {exc}"[:120]
        return obs


def domain_of(uri: str) -> str:
    from urllib.parse import urlparse

    if "{" in uri or not uri.startswith(("http://", "https://")):
        return ""
    host = (urlparse(uri).hostname or "").lower()
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) > 2 else host


def dns_posture(domain: str) -> dict:
    """SPF / DMARC / MX in one pass; DKIM selectors tried only if cheap."""
    result = {"spf": [], "dmarc": [], "mx": [], "dkim": []}
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5

    def txt(name: str) -> list[str]:
        try:
            answers = resolver.resolve(name, "TXT", raise_on_no_answer=False)
        except Exception:  # noqa: BLE001
            return []
        if answers.rrset is None:
            return []
        out = []
        for answer in answers.rrset:
            joined = "".join(part.decode("utf-8", "replace") for part in answer.strings)
            out.append(joined)
        return out

    result["spf"] = [r for r in txt(domain) if r.lower().startswith("v=spf1")]
    result["dmarc"] = [r for r in txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    try:
        answers = resolver.resolve(domain, "MX", raise_on_no_answer=False)
        if answers.rrset is not None:
            result["mx"] = [str(a.exchange).rstrip(".") for a in answers.rrset]
    except Exception:  # noqa: BLE001
        pass
    for selector in ("default", "google", "selector1", "selector2", "k1", "s1"):
        if any("v=dkim1" in r.lower() for r in txt(f"{selector}._domainkey.{domain}")):
            result["dkim"].append(selector)
    return result


def takeover_signal(uri: str) -> str:
    """Resolve the host and read its CNAME; a third-party target is worth a module run."""
    from urllib.parse import urlparse

    host = (urlparse(uri if "://" in uri else f"https://{uri}").hostname or "").lower()
    if not host:
        return ""
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5
        answers = resolver.resolve(host, "CNAME", raise_on_no_answer=False)
        if answers.rrset is not None:
            return str(answers.rrset[0].target).rstrip(".")
    except Exception:  # noqa: BLE001
        return ""
    return ""


# ── Report rendering ─────────────────────────────────────────────────

MODULE_MAP = {
    "subdomain takeover": ("subdomain_takeover", "dangling CNAME → unclaimed service page"),
    "spf": ("email_security", "SPF qualifier / duplicate record"),
    "dmarc": ("email_security", "missing, p=none, sp=none, pct<100"),
    "dkim": ("email_security", "no selector answers"),
    "security headers": ("headers_scanner", "CSP / HSTS / XFO / referrer / permissions"),
    "cookie": ("active_posture_scanner", "HttpOnly / Secure / SameSite on session cookies"),
    "cors": ("cors_scanner", "origin reflection with credentials"),
    "injection": ("sqli_scanner / xss_scanner / ssti_scanner / lfi_scanner", "baseline-gated oracles"),
    "nosql": ("nosqli_scanner", "operator injection in JSON bodies"),
    "idor": ("idor_scanner", "object-swap stability across ids"),
    "oauth": ("oauth_scanner", "redirect_uri, state, implicit flow, PKCE"),
    "cache": ("cache_poisoning", "unkeyed header survives a headerless request"),
    "blind xss": ("blind_xss", "OOB callback from a stored field"),
    "api": ("api_scanner / nosqli_scanner / mass_assignment", "schema, auth, binding"),
    "sso": ("auth_scanner / oauth_scanner", "session and token handling"),
}


def severity_for_observation(obs: Observation) -> list[tuple[str, str, str]]:
    """Cheap, defensible issues visible from one request. (severity, title, note)"""
    out: list[tuple[str, str, str]] = []
    if not obs.reachable:
        return out
    if not obs.csp:
        out.append(("low", "No Content-Security-Policy", "Clickjacking/XSS impact multiplier; often accepted at low."))
    if not obs.hsts and obs.target.startswith("https://"):
        out.append(("low", "No HSTS header", "First-request downgrade risk."))
    if not obs.xfo and not obs.csp:
        out.append(("low", "No frame-ancestors / X-Frame-Options", "Framing possible."))
    if not obs.nosniff:
        out.append(("info", "Missing X-Content-Type-Options", "MIME sniffing."))
    if not obs.referrer:
        out.append(("info", "No Referrer-Policy", "URL leakage to third parties."))
    if obs.cors_origin == "*" and obs.cors_credentials.lower() == "true":
        out.append(
            ("medium", "CORS wildcard with credentials", "Browser rejects this combination; still a misconfiguration.")
        )
    for cookie in obs.cookies_missing_flags:
        out.append(("low", "Cookie flag gap", cookie))
    return out


def build_report(program: Program, observations: dict[str, Observation], dns: dict[str, dict]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    reachable = [o for o in observations.values() if o.reachable]
    unreachable = [o for o in observations.values() if not o.reachable]
    issues = [(o, issue) for o in reachable for issue in severity_for_observation(o)]

    lines: list[str] = []
    add = lines.append

    add(f"# {program.name}")
    add("")
    add(
        f"**Program:** [{program.slug}]({program.platform_url}) · **Platform:** Bugcrowd"
        + (" · **Expedited triage**" if program.expedited else "")
    )
    add(
        f"**Reward:** {program.reward}"
        + (f" · max **{program.reward_max:,} {program.reward_unit}**" if program.reward_max else "")
    )
    add(f"**Report generated:** {now}")
    add(f"**Scope:** {len(program.targets)} in-scope target(s), {len(program.out_of_scope)} excluded")
    add("")
    add(f"> {program.tagline}")
    add("")

    # 1. Verdict
    add("## 1. Verdict")
    add("")
    if not program.targets:
        add(
            "**Scope is not public.** The published brief lists no targets, which usually means the program "
            "is invite-only or the scope lives behind a login. Open the program page and record the scope by "
            "hand before spending time; nothing below can be verified without a target."
        )
    elif not reachable:
        add(
            "No in-scope host answered a plain GET during this pass. Every host is either behind a WAF "
            "challenge, requires authentication, or was unreachable at collection time — confirm by hand "
            "before investing time."
        )
        templated = [t.uri for t in program.targets if "{" in t.uri]
        if templated:
            add("")
            add(
                f"{len(templated)} of {len(program.targets)} targets are templated "
                f"(`{templated[0]}`). Testing needs a live tenant: register the program's test account, "
                "open the app once, and scan the resulting host."
            )
    else:
        best = max(reachable, key=lambda o: (o.forms, len(o.cookies), o.status == 200))
        add(f"**{len(reachable)}/{len(program.targets)} hosts reachable.** Start with `{best.target}`.")
        templated = [t.uri for t in program.targets if "{" in t.uri]
        if templated:
            add("")
            add(
                f"Scope includes templated patterns ({', '.join(f'`{t}`' for t in templated[:3])}); "
                "a live tenant is needed to test them. Sign up for the program's test account first."
            )
        add("")
        if issues:
            lows = sum(1 for _, (sev, _, _) in issues if sev == "low")
            mediums = sum(1 for _, (sev, _, _) in issues if sev == "medium")
            add(
                f"Passive pass found **{len(issues)} postural gap(s)** "
                f"({mediums} medium, {lows} low). These are cheap but often `Informational`; the money is in "
                "sections 4–6."
            )
        add("")
    add("")

    # 2. Scope
    add("## 2. Scope")
    add("")
    if program.targets:
        add("| Target | Type | Technologies |")
        add("|---|---|---|")
        for target in program.targets:
            tech = ", ".join(target.tags[:6]) or "—"
            if "{" in target.uri:
                tech = (tech + " · **templated scope**").strip(" ·")
            add(f"| `{target.uri}` | {target.category} | {tech} |")
        add("")
    if program.out_of_scope:
        add("**Explicitly out of scope:**")
        add("")
        for target in program.out_of_scope[:40]:
            if target.uri.startswith("("):
                add(f"- {target.uri.strip('()')}")
            else:
                add(f"- `{target.uri}`")
        add("")
    if program.overview:
        add("<details><summary>Program brief (targets overview)</summary>")
        add("")
        for line in program.overview.splitlines():
            add(line.rstrip())
        add("")
        add("</details>")
        add("")
    if program.vrt_rules:
        add(program.vrt_rules)
        add("")

    # 3. Live observations
    add("## 3. Live observations")
    add("")
    if reachable:
        add("| Host | Status | Time | Server | CDN | CSP | HSTS | XFO | CORS |")
        add("|---|---|---|---|---|---|---|---|---|")
        for obs in sorted(reachable, key=lambda o: o.target):
            add(
                f"| `{obs.target}` | {obs.status} | {obs.elapsed:.2f}s | {obs.server or '—'} | "
                f"{obs.cdn or '—'} | {'yes' if obs.csp else '**no**'} | {'yes' if obs.hsts else '**no**'} | "
                f"{'yes' if obs.xfo else '**no**'} | {obs.cors_origin or '—'} |"
            )
        add("")
        for obs in sorted(reachable, key=lambda o: o.target):
            details = []
            if obs.title:
                details.append(f"title `{obs.title}`")
            if obs.forms:
                details.append(f"{obs.forms} form(s)")
            if obs.cookies:
                details.append("cookies: " + ", ".join(f"`{c}`" for c in obs.cookies[:3]))
            if obs.redirect_chain:
                details.append(f"redirects to `{obs.final_url}`")
            if details:
                add(f"- `{obs.target}` — " + "; ".join(details))
        add("")
    if unreachable:
        add("**Not answering plain GET:**")
        add("")
        for obs in unreachable:
            add(
                f"- `{obs.target}` — {obs.error or 'no response'}"
                + (" (TLS certificate problem: fix before scanning, or the WAF intercepts)" if obs.ssl_error else "")
            )
        add("")

    # 4. DNS posture
    if dns:
        add("## 4. Email and DNS posture")
        add("")
        add("| Domain | SPF | DMARC | DKIM | MX |")
        add("|---|---|---|---|---|")
        for domain, record in sorted(dns.items()):
            spf = f"`{record['spf'][0][:46]}`" if record["spf"] else "**missing**"
            dmarc_match = re.search(r"p\s*=\s*(\w+)", record["dmarc"][0]) if record["dmarc"] else None
            dmarc = (
                f"`p={dmarc_match.group(1)}`" if dmarc_match else ("**missing**" if not record["dmarc"] else "present")
            )
            dkim = ", ".join(record["dkim"][:3]) or "**none**"
            mx = ", ".join(record["mx"][:2]) or "none"
            add(f"| `{domain}` | {spf} | {dmarc} | {dkim} | {mx} |")
        add("")
        spf_missing = [d for d, r in dns.items() if not r["spf"]]
        dmarc_weak = [d for d, r in dns.items() if not r["dmarc"] or re.search(r"p\s*=\s*none", r["dmarc"][0], re.I)]
        if dmarc_weak:
            add(
                f"- DMARC missing or `p=none` on **{', '.join(dmarc_weak)}** → spoofable sender; "
                "usually `Low`/`Medium` but accepted fast."
            )
        if spf_missing:
            add(f"- No SPF on **{', '.join(spf_missing)}**.")
        add("")

    # 5. Findings
    add("## 5. Passive findings (ready to verify)")
    add("")
    if issues:
        add("| # | Severity | Host | Finding |")
        add("|---|---|---|---|")
        for index, (obs, (severity, title, _note)) in enumerate(issues[:25], start=1):
            add(f"| {index} | {severity} | `{obs.target}` | {title} |")
        add("")
        add(
            "Each one is a single request to reproduce: the header is absent in the response. "
            "Bundle them into one report per host rather than filing each separately."
        )
        add("")
    else:
        add("Posture is clean from a single request: headers, CORS and cookie flags are set.")
        add("")

    # 6. Test plan
    add("## 6. Test plan, highest expected value first")
    add("")
    add("| Priority | Class | SENTINEL module | Why here |")
    add("|---|---|---|---|")
    plan: list[tuple[int, str, str, str]] = []
    has_api = any("api" in t.category.lower() or "api" in " ".join(t.tags).lower() for t in program.targets)
    has_forms = any(o.forms for o in reachable)
    has_login = any(re.search(r"login|sign.?in|auth|sso", o.title + o.target, re.I) for o in reachable)
    if has_api:
        plan.append(
            (
                1,
                "API authorisation / BOLA",
                "idor_scanner + api_scanner",
                "API targets are listed; object-level access control pays best in fintech/api programs",
            )
        )
        plan.append(
            (
                2,
                "NoSQL / mass assignment",
                "nosqli_scanner + mass_assignment",
                "JSON APIs bind request bodies; operator injection and extra-field echo are quick wins",
            )
        )
    if has_forms or has_login:
        plan.append(
            (
                1,
                "Injection on discovered inputs",
                "sqli_scanner, xss_scanner, ssti_scanner",
                "Forms present; the engines test query/form/JSON/header/cookie surfaces",
            )
        )
        plan.append(
            (2, "IDOR", "idor_scanner", "Numeric ids in links and forms; swap stability proves object references")
        )
    plan.append(
        (2, "Subdomain takeover", "subdomain_takeover", "Cheap DNS-only sweep; dangling CNAMEs pay Medium/High")
    )
    plan.append(
        (
            3,
            "OAuth / SSO misconfiguration",
            "oauth_scanner",
            "Only if a login button leads to an authorisation endpoint",
        )
    )
    plan.append((3, "Cache poisoning", "cache_poisoning", "Only where a CDN is present"))
    plan.append((4, "Blind XSS", "blind_xss", "Needs an admin/stored view; requires SENTINEL_OOB_BASE_URL"))
    for priority, label, module, why in sorted(plan, key=lambda row: (row[0], row[1]))[:9]:
        add(f"| {priority} | {label} | `{module}` | {why} |")
    add("")
    add("Run it with the program scope enforced:")
    add("")
    add("```bash")
    base_domains = sorted({domain_of(t.uri) for t in program.targets if domain_of(t.uri)})
    if not base_domains:
        base_domains = ["example.com"]
    add(f'sentinel-program add {program.slug} --name "{program.name}" \\')
    for domain in base_domains[:6]:
        add(f"  --domain {domain} \\")
    for target in program.targets[:8]:
        if target.uri.rstrip("/").count("/") > 3:
            continue
    add(f"  --reward {program.reward_min or 0}-{program.reward_max or 0} --platform bugcrowd")
    add(f"sentinel-program scan {program.slug} -p bounty_full --out-file reports/{program.slug}.json")
    add("```")
    add("")

    # 7. Notes
    add("## 7. Notes and caveats")
    add("")
    add(
        "- Observations are one GET per host with a normal browser UA. A WAF challenge page makes header "
        "findings unreliable; re-run after allowlisting, or treat them as unverified."
    )
    add(
        "- Header findings (`CSP`, `HSTS`, `X-Frame-Options`) are accepted by most programs only as "
        "`Informational`/`Low`. Do not stop at them."
    )
    add(
        "- Scope is taken from the program's published brief at the time above. Re-check the brief before "
        "submitting; programs change scope without notice."
    )
    if program.credential_note:
        add(f"- Credentials: {program.credential_note}")
    add("")
    add("---")
    add("")
    add(
        "Generated by `scripts/bugcrowd_reports.py` from the public engagement brief plus live probes. "
        "Every finding still needs a manual reproduction before submission."
    )
    add("")
    return "\n".join(lines)


# ── Main ─────────────────────────────────────────────────────────────


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Bugcrowd per-program recon reports")
    parser.add_argument("--out", default="Bugcrowd", help="Output directory")
    parser.add_argument("--pages", type=int, default=1, help="Listing pages to read (24 programs per page)")
    parser.add_argument("--skip-probe", action="store_true", help="Scope only, no HTTP/DNS probes")
    parser.add_argument("--max-targets", type=int, default=25, help="Probe at most this many hosts per program")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Listing programs ({args.pages} page(s))...")
    entries = list_programs(args.pages)
    print(f"  {len(entries)} program(s)")

    written = 0
    for index, entry in enumerate(entries, start=1):
        slug = (entry.get("briefUrl") or "").rsplit("/", 1)[-1] or f"program-{index}"
        print(f"[{index}/{len(entries)}] {slug}")
        program = collect_program(entry)
        if program is None:
            continue

        observations: dict[str, Observation] = {}
        dns: dict[str, dict] = {}
        if not args.skip_probe and program.targets:
            probe_targets = [t.uri for t in program.targets if t.uri.startswith(("http://", "https://"))][
                : args.max_targets
            ]
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                for obs in pool.map(probe, probe_targets):
                    observations[obs.target] = obs
            domains = sorted({domain_of(uri) for uri in probe_targets if domain_of(uri)})
            if domains:
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    for domain, record in zip(domains, pool.map(dns_posture, domains), strict=False):
                        dns[domain] = record
            cnames = {uri: takeover_signal(uri) for uri in probe_targets}
            dangling = {uri: cname for uri, cname in cnames.items() if cname}
            if dangling:
                program.vrt_rules = (program.vrt_rules + "\n" if program.vrt_rules else "") + "\n".join(
                    f"**CNAME:** `{uri}` → `{cname}`" for uri, cname in list(dangling.items())[:10]
                )

        report = build_report(program, observations, dns)
        path = out_dir / f"{slug}.md"
        path.write_text(report, encoding="utf-8")
        written += 1
        reachable = sum(1 for o in observations.values() if o.reachable)
        print(f"    -> {path} ({len(program.targets)} targets, {reachable} reachable)")

    index_lines = ["# Bugcrowd program reports", "", f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}.", ""]
    index_lines.append("| Program | Reward max | Targets | Report |")
    index_lines.append("|---|---|---|---|")
    for path in sorted(out_dir.glob("*.md")):
        if path.name == "README.md":
            continue
        text = path.read_text(encoding="utf-8")
        name_match = re.search(r"^# (.+)$", text, re.M)
        reward_match = re.search(r"max \*\*([\d,]+)", text)
        scope_match = re.search(r"(\d+) in-scope target", text)
        index_lines.append(
            f"| {name_match.group(1) if name_match else path.stem} | "
            f"{reward_match.group(1) if reward_match else '—'} | "
            f"{scope_match.group(1) if scope_match else '—'} | [{path.name}]({path.name}) |"
        )
    (out_dir / "README.md").write_text("\n".join(index_lines) + "\n", encoding="utf-8")

    print(f"\nWrote {written} report(s) to {out_dir}/ and an index at {out_dir}/README.md")


if __name__ == "__main__":
    main()
