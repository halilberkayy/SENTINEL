"""Import a bug bounty program's scope instead of typing it in.

Sources:

* HackerOne Hacker API: ``GET /v1/hackers/programs/{handle}/structured_scopes``
  with HTTP Basic auth (API token identifier + value from
  HACKERONE_API_USERNAME / HACKERONE_API_TOKEN). Paged with ``page[size]``
  (max 100) and ``links.next``; the endpoint is limited to 50 requests a minute.
* A HackerOne scope CSV download (columns ``identifier`` or ``asset_identifier``,
  ``asset_type``, ``eligible_for_submission``).
* Intigriti Researcher API (V1, beta): ``GET /external/researcher/v1/programs``
  and ``/programs/{id}`` with a Bearer personal access token
  (INTIGRITI_API_TOKEN). Shapes follow Intigriti's own scope importer
  (github.com/intigriti/iqs): ``domains.content[]`` with ``type.value``,
  ``endpoint`` and ``tier.value`` (an "Out Of Scope" tier is an exclusion), and
  ``rulesOfEngagement.content.testingRequirements`` for the required
  User-Agent and request header.
* A plain text list, for platforms without a researcher API this tool uses
  (Bugcrowd, YesWeHack): one target per line, ``-`` or ``!`` in front of an
  exclusion, ``#`` for comments.

Assets SENTINEL cannot test (mobile apps, source code, hardware, CIDR ranges)
are listed in the program notes rather than dropped silently. Assets marked
not eligible for submission become exclusions. The result is a normal program
file under config/programs: read it before scanning, the platform page is the
authority.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from .programs import (
    Program,
    _clean_host,
    _looks_like_range,
    _networks,
    _valid_host,
    header_problem,
    import_header_allowed,
    program_from_dict,
)

HACKERONE_API = "https://api.hackerone.com/v1"
INTIGRITI_API = "https://api.intigriti.com/external/researcher/v1"
PAGE_SIZE = 100
MAX_PAGES = 100
_HOST_TYPES = {"url", "domain", "api", "website"}
_WILDCARD_TYPES = {"wildcard"}
_IP_TYPES = {"ip_address", "ip", "cidr", "ip_range"}


@dataclass
class ScopeAsset:
    identifier: str
    asset_type: str = "url"
    in_scope: bool = True
    instruction: str = ""


@dataclass
class ImportedScope:
    domains: list[str] = field(default_factory=list)
    wildcards: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)
    untestable: list[str] = field(default_factory=list)
    # Out-of-scope assets SENTINEL cannot express as an exclusion (CIDR ranges,
    # identifiers that are not a host). Importing without them widens the scope.
    unrepresented_exclusions: list[str] = field(default_factory=list)


class ScopeImportError(ValueError):
    """The imported scope cannot be represented without widening it."""


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _place(scope: ImportedScope, raw: str, kind: str, asset: ScopeAsset) -> None:
    ranges = _networks(raw)
    network = ranges[0] if len(ranges) == 1 else None
    host = str(network) if network is not None else _clean_host(raw)
    # "10.0.0.0/33" is meant as a range: never let it fall back to one address.
    representable = bool(ranges) or (not _looks_like_range(raw) and _valid_host(host))
    # Exclusions first and whatever the asset type: dropping one would widen the
    # scope a wildcard grants, so one that cannot be represented is reported.
    if not asset.in_scope:
        if ranges:
            scope.exclusions.extend(str(n) for n in ranges)
        elif representable:
            scope.exclusions.append(host)
        else:
            scope.unrepresented_exclusions.append(f"{raw} ({asset.asset_type or 'unknown type'})")
        return
    hostlike = kind in _HOST_TYPES | _WILDCARD_TYPES | _IP_TYPES or kind == ""
    if not hostlike or not representable:
        scope.untestable.append(f"{raw} ({asset.asset_type or 'unknown type'})")
    elif ranges:
        scope.ips.extend(str(n) for n in ranges)  # addresses and CIDR ranges, as ipaddress writes them
    elif kind in _WILDCARD_TYPES or host.startswith("*."):
        scope.wildcards.append(host)
    elif raw.lower().startswith(("http://", "https://")) and raw.split("://", 1)[1].rstrip("/").count("/"):
        scope.urls.append(raw)
    else:
        scope.domains.append(host)


def classify(assets: Iterable[ScopeAsset]) -> ImportedScope:
    """Sort assets into the program scope buckets."""
    scope = ImportedScope()
    for asset in assets:
        kind = asset.asset_type.strip().lower()
        # HackerOne identifiers sometimes list several hosts: "a.example.com, b.example.com".
        for raw in (part.strip() for part in asset.identifier.split(",")):
            if raw:
                _place(scope, raw, kind, asset)
    return scope


_RATE_RE = re.compile(
    r"(?i)\b(\d{1,4}(?:\.\d{1,3})?)\s{0,3}(?:requests?|reqs?|req)\s{0,3}(?:per|/|an?|each)?\s{0,3}"
    r"(second|sec|s|minute|min|m)\b"
)
_RPS_RE = re.compile(r"(?i)\b(\d{1,4}(?:\.\d{1,3})?)\s{0,3}(rps|rpm)\b")
_HEADER_RULE_RE = re.compile(r"\b(X-[A-Za-z0-9-]{1,60})\s{0,3}:\s{0,3}(<[^>\n]{1,80}>|[^\s,;\"'`]{1,120})")
_PLACEHOLDER_RE = re.compile(r"[<>{}\[\]]|(?i:your|username|handle|h1user|researcher)")


@dataclass
class ProgramRules:
    """Testing rules read from a program brief or scope instructions."""

    rate_limit: float = 0.0  # the strictest requests-per-second figure found
    headers: dict[str, str] = field(default_factory=dict)  # concrete values, applied
    header_templates: dict[str, str] = field(default_factory=dict)  # placeholders, to fill in
    refused_headers: dict[str, str] = field(default_factory=dict)  # not identification headers: not applied


def rules_from_text(text: str) -> ProgramRules:
    """Find a request-rate ceiling and required X- headers in free text."""
    rules = ProgramRules()
    rates: list[float] = []
    for number, unit in _RATE_RE.findall(text or ""):
        rate = float(number)
        rates.append(rate / 60 if unit.lower().startswith("m") else rate)
    for number, unit in _RPS_RE.findall(text or ""):
        rate = float(number)
        rates.append(rate / 60 if unit.lower() == "rpm" else rate)
    rates = [r for r in rates if r > 0]
    if rates:
        rules.rate_limit = round(min(rates), 3)
    for name, value in _HEADER_RULE_RE.findall(text or ""):
        value = value.rstrip(".)")  # sentence punctuation is not part of the value
        if not import_header_allowed(name, value):
            rules.refused_headers.setdefault(name, value)
            continue
        target = rules.header_templates if _PLACEHOLDER_RE.search(value) else rules.headers
        target.setdefault(name, value)
    return rules


def program_from_import(
    program_id: str,
    name: str,
    platform: str,
    assets: Iterable[ScopeAsset],
    *,
    url: str = "",
    allow_unrepresented_exclusions: bool = False,
    rules_text: str = "",
    platform_rules: ProgramRules | None = None,
    extra_notes: Iterable[str] = (),
) -> Program:
    assets = list(assets)
    scope = classify(assets)
    notes = ["Imported scope. Check it against the program page before scanning.", *extra_notes]
    rules = rules_from_text("\n".join([rules_text, *(a.instruction for a in assets if a.instruction)]))
    if platform_rules is not None:
        # The platform's structured rules win over what was read from free text.
        rules.headers.update(platform_rules.headers)
        rules.header_templates.update(platform_rules.header_templates)
        rules.refused_headers.update(platform_rules.refused_headers)
        rules.rate_limit = platform_rules.rate_limit or rules.rate_limit
    if rules.header_templates:
        notes.append(
            "Required header(s) need your value before scanning (add under required_headers): "
            + "; ".join(f"{k}: {v}" for k, v in rules.header_templates.items())
        )
    if rules.refused_headers:
        notes.append(
            "Header(s) found in the rules but not applied (only User-Agent and identification headers "
            "are applied automatically; add by hand if the program really requires them): "
            + "; ".join(f"{k}: {v}" for k, v in rules.refused_headers.items())
        )
    if rules.rate_limit:
        notes.append(f"Rate limit read from the brief: {rules.rate_limit:g} requests per second.")
    if scope.unrepresented_exclusions:
        if not allow_unrepresented_exclusions:
            raise ScopeImportError(
                "These out-of-scope assets cannot be written as exclusions, so importing would widen "
                "the scope: "
                + "; ".join(scope.unrepresented_exclusions)
                + ". Edit the program file by hand, or pass --allow-unrepresented-exclusions and "
                "make sure no in-scope wildcard covers them."
            )
        notes.append("OUT OF SCOPE but not enforced (add by hand): " + "; ".join(scope.unrepresented_exclusions))
    if scope.untestable:
        notes.append("Not imported (not a host SENTINEL can test): " + "; ".join(scope.untestable))
    return program_from_dict(
        {
            "id": program_id,
            "name": name,
            "platform": platform,
            "url": url,
            "scope": {
                "domains": scope.domains,
                "wildcards": scope.wildcards,
                "urls": scope.urls,
                "ips": scope.ips,
            },
            "exclusions": scope.exclusions,
            "required_headers": rules.headers,
            "rate_limit": rules.rate_limit,
            "notes": "\n".join(notes),
        }
    )


def assets_from_hackerone_json(pages: Iterable[dict[str, Any]]) -> list[ScopeAsset]:
    assets: list[ScopeAsset] = []
    for page in pages:
        for item in page.get("data") or []:
            attributes = item.get("attributes") or {}
            assets.append(
                ScopeAsset(
                    identifier=str(attributes.get("asset_identifier") or ""),
                    asset_type=str(attributes.get("asset_type") or ""),
                    in_scope=_truthy(attributes.get("eligible_for_submission", True)),
                    instruction=str(attributes.get("instruction") or ""),
                )
            )
    return assets


def assets_from_hackerone_csv(text: str) -> list[ScopeAsset]:
    reader = csv.DictReader(io.StringIO(text))
    assets = []
    for row in reader:
        identifier = row.get("identifier") or row.get("asset_identifier") or ""
        assets.append(
            ScopeAsset(
                identifier=identifier,
                asset_type=row.get("asset_type") or "",
                in_scope=_truthy(row.get("eligible_for_submission", "true")),
                instruction=row.get("instruction") or "",
            )
        )
    return assets


def assets_from_text(text: str) -> list[ScopeAsset]:
    assets = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        excluded = entry[0] in "-!"
        identifier = entry[1:].strip() if excluded else entry
        assets.append(ScopeAsset(identifier=identifier, asset_type="", in_scope=not excluded))
    return assets


# ── Intigriti ─────────────────────────────────────────────────────────
_INTIGRITI_TYPES = {"url": "url", "wildcard": "wildcard", "api": "api", "iprange": "ip_range"}
_IN_SCOPE_TIER_RE = re.compile(r"^(?:tier\d{1,2}|nobounty|norewards?)$")


def _tier(domain: dict[str, Any]) -> str:
    """The tier without spaces, dashes or underscores, lower case: "tier1", "outofscope"."""
    return re.sub(r"[\s_-]+", "", _enum_value(domain.get("tier")).lower())


def _intigriti_in_scope(domain: dict[str, Any]) -> bool:
    """Fail closed: only a known in-scope tier counts; unknown or missing is out of scope."""
    return bool(_IN_SCOPE_TIER_RE.match(_tier(domain)))


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _enum_value(value: Any) -> str:
    return str((value or {}).get("value") or "") if isinstance(value, dict) else str(value or "")


def assets_from_intigriti(details: dict[str, Any]) -> list[ScopeAsset]:
    """Scope assets from an Intigriti program details response."""
    assets = []
    for domain in ((details.get("domains") or {}).get("content")) or []:
        kind = _enum_value(domain.get("type")).strip().lower()
        assets.append(
            ScopeAsset(
                identifier=str(domain.get("endpoint") or ""),
                # Unknown types (android, ios, other) keep their name and land in "not imported".
                asset_type=_INTIGRITI_TYPES.get(kind, kind or "other"),
                in_scope=_intigriti_in_scope(domain),
                instruction=str(domain.get("description") or ""),
            )
        )
    return assets


def rules_from_intigriti(details: dict[str, Any]) -> tuple[ProgramRules, list[str]]:
    """Required headers from the program's testing requirements, plus notes."""
    content = ((details.get("rulesOfEngagement") or {}).get("content")) or {}
    requirements = content.get("testingRequirements") or {}
    rules = ProgramRules()
    notes: list[str] = []
    specs = []
    if requirements.get("userAgent"):
        specs.append(("User-Agent", str(requirements["userAgent"])))
    header = str(requirements.get("requestHeader") or "")
    if ":" in header:
        name, _, value = header.partition(":")
        specs.append((name.strip(), value.strip()))
    for name, value in specs:
        if not name or not value:
            continue
        if not import_header_allowed(name, value):
            problem = header_problem(name, value) or "not an identification header, so not applied automatically"
            notes.append(f"Requested header not applied ({name}): {problem}. Read the rules of engagement.")
            continue
        if _PLACEHOLDER_RE.search(value):
            rules.header_templates[name] = value
        else:
            rules.headers[name] = value
    if requirements.get("automatedTooling") is not None:
        notes.append(
            f"Intigriti automatedTooling setting: {requirements['automatedTooling']} "
            "(read the program's rules of engagement for what it allows)."
        )
    unknown = sorted(
        {
            f"{d.get('endpoint')} (tier {_enum_value(d.get('tier')) or 'missing'})"
            for d in ((details.get("domains") or {}).get("content")) or []
            if _tier(d) != "outofscope" and not _intigriti_in_scope(d)
        }
    )
    if unknown:
        notes.append("Unknown tier, treated as OUT OF SCOPE (check the program page): " + "; ".join(unknown))
    if content.get("safeHarbour") is False:
        notes.append("The program does not state safe harbour.")
    return rules, notes


async def fetch_intigriti_program(program: str, token: str, *, api_base: str = INTIGRITI_API) -> dict[str, Any]:
    """Program details by id, or by handle (looked up in the programs you can see)."""
    base = api_base.rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:

        async def get(url: str) -> Any:
            async with session.get(url, headers=headers, allow_redirects=False) as response:
                if response.status == 401:
                    raise PermissionError("Intigriti rejected the API token (401). Check that it has not expired.")
                if response.status == 404:
                    raise LookupError(f"Intigriti program '{program}' not found or not visible to this account.")
                if response.status == 429:
                    raise RuntimeError("Intigriti rate limit reached; try again later.")
                response.raise_for_status()
                return await response.json()

        program_id = program
        if not _UUID_RE.match(program):
            wanted = program.strip().lower()
            offset, found = 0, None
            while found is None and offset < MAX_PAGES * 500:
                listing = await get(f"{base}/programs?limit=500&offset={offset}")
                records = listing.get("records") or []
                found = next(
                    (
                        r
                        for r in records
                        if wanted in {str(r.get("handle", "")).lower(), str(r.get("name", "")).lower()}
                    ),
                    None,
                )
                if len(records) < 500:
                    break
                offset += 500
            if found is None:
                raise LookupError(f"Intigriti program '{program}' not found among the programs this token can see.")
            program_id = str(found.get("id"))
        return dict(await get(f"{base}/programs/{program_id}"))


async def fetch_hackerone_scope(
    handle: str, username: str, token: str, *, api_base: str = HACKERONE_API
) -> list[dict[str, Any]]:
    """Every page of a program's structured scopes, following links.next."""
    url: str | None = f"{api_base.rstrip('/')}/hackers/programs/{handle}/structured_scopes?page%5Bsize%5D={PAGE_SIZE}"
    pages: list[dict[str, Any]] = []
    auth = aiohttp.BasicAuth(username, token)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        while url and len(pages) < MAX_PAGES:
            async with session.get(url, auth=auth, headers={"Accept": "application/json"}) as response:
                if response.status == 401:
                    raise PermissionError("HackerOne rejected the API credentials (401).")
                if response.status == 404:
                    raise LookupError(f"HackerOne program '{handle}' not found or not visible to this account.")
                if response.status == 429:
                    raise RuntimeError("HackerOne rate limit reached (structured scopes: 50 requests a minute).")
                response.raise_for_status()
                page = await response.json()
            pages.append(page)
            next_url = (page.get("links") or {}).get("next")
            # Follow pagination only on the API host: the token goes with it.
            url = next_url if isinstance(next_url, str) and next_url.startswith(api_base.rstrip("/")) else None
    return pages
