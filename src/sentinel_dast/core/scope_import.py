"""Import a bug bounty program's scope instead of typing it in.

Sources:

* HackerOne Hacker API: ``GET /v1/hackers/programs/{handle}/structured_scopes``
  with HTTP Basic auth (API token identifier + value from
  HACKERONE_API_USERNAME / HACKERONE_API_TOKEN). Paged with ``page[size]``
  (max 100) and ``links.next``; the endpoint is limited to 50 requests a minute.
* A HackerOne scope CSV download (columns ``identifier`` or ``asset_identifier``,
  ``asset_type``, ``eligible_for_submission``).
* A plain text list, for platforms without a researcher API (Bugcrowd,
  Intigriti, YesWeHack): one target per line, ``-`` or ``!`` in front of an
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

from .programs import Program, _clean_host, _valid_host, program_from_dict

HACKERONE_API = "https://api.hackerone.com/v1"
PAGE_SIZE = 100
MAX_PAGES = 100
_HOST_TYPES = {"url", "domain", "api", "website"}
_WILDCARD_TYPES = {"wildcard"}
_IP_TYPES = {"ip_address", "ip"}
_CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")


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
    host = _clean_host(raw)
    representable = not _CIDR_RE.match(raw) and _valid_host(host)
    # Exclusions first and whatever the asset type: dropping one would widen the
    # scope a wildcard grants, so one that cannot be represented is reported.
    if not asset.in_scope:
        if representable:
            scope.exclusions.append(host)
        else:
            scope.unrepresented_exclusions.append(f"{raw} ({asset.asset_type or 'unknown type'})")
        return
    hostlike = kind in _HOST_TYPES | _WILDCARD_TYPES | _IP_TYPES or kind == ""
    # _clean_host would cut "10.0.0.0/8" to the single address 10.0.0.0, so an
    # in-scope range is listed as untestable rather than turned into the wrong scope.
    if not hostlike or not representable:
        scope.untestable.append(f"{raw} ({asset.asset_type or 'unknown type'})")
    elif kind in _IP_TYPES or host.replace(".", "").isdigit():
        scope.ips.append(host)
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


def program_from_import(
    program_id: str,
    name: str,
    platform: str,
    assets: Iterable[ScopeAsset],
    *,
    url: str = "",
    allow_unrepresented_exclusions: bool = False,
) -> Program:
    scope = classify(assets)
    notes = ["Imported scope. Check it against the program page before scanning."]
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
