"""
Web cache poisoning engine.

The test is a three-step sequence, and the middle step is the whole point:

  1. send a request with a poisoned header value,
  2. request the *same* URL with no header,
  3. the second response must contain the poison.

Step 3 is what separates "the header is reflected" (harmless) from "the header
was stored for everyone" (poisoning). A cache-buster makes each trial
independent, otherwise the first trial poisons the URL for the rest of the scan
and every later module sees the poison as baseline content.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..core.injection import INJECTABLE_HEADERS
from ..core.proof import Response, capture
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

# Headers that caches are known to key on (or wrongly ignore).
POISON_HEADERS: tuple[str, ...] = (
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Proto",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Host",
    "X-Forwarded-Port",
    "X-Original-Host",
    "Forwarded",
    "Referer",
)

# Where a poisoned value usually surfaces in the cached body.
_REFLECT_PATTERNS = (
    r"<script[^>]+src=[\"'][^\"']*{marker}",
    r"<link[^>]+href=[\"'][^\"']*{marker}",
    r"<a[^>]+href=[\"'][^\"']*{marker}",
    r"action=[\"'][^\"']*{marker}",
    r"{marker}",
)


class CachePoisoningScanner(BaseScanner):
    """Unkeyed-header cache poisoning detector."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "CachePoisoningScanner"
        self.description = "Web cache poisoning: unkeyed header input that survives into an unkeyed request"
        self.version = "1.0.0"
        self.capabilities = [
            "Unkeyed header detection",
            "Cache-hit verification (second request)",
            "Cache-buster isolation",
            "Header reflection mapping",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Poison, re-request without the header, and check what survived."""
        logger.info("Cache poisoning scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            baseline = await capture(self.http_client, "GET", _with_buster(url, "baseline"))
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, header in enumerate(POISON_HEADERS):
                if progress_callback:
                    self._update_progress(
                        progress_callback, 10 + int(index / len(POISON_HEADERS) * 85), f"Poisoning via {header}"
                    )
                finding = await self._probe_header(url, header, baseline)
                if finding:
                    findings.append(finding)

            if progress_callback:
                self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if findings else "Clean"
            return self._format_result(
                status,
                f"Tested {len(POISON_HEADERS)} unkeyed header candidates; {len(findings)} survived into a clean request.",
                findings,
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Cache poisoning scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe_header(self, url: str, header: str, baseline: Response) -> Vulnerability | None:
        marker = f"sntl{secrets.token_hex(4)}"
        host = urlparse(url).hostname or "example.test"
        # The value has to look like a host for most apps to use it.
        poisoned_value = f"{marker}.{host}"
        trial_url = _with_buster(url, marker)

        first = await capture(self.http_client, "GET", trial_url, headers={header: poisoned_value})
        if not first.ok:
            return None

        # Re-request with no header at all: only a cache can still know the value.
        second = await capture(self.http_client, "GET", trial_url)
        if not second.ok:
            return None

        if marker not in (second.body or "") and not _header_has(second, marker):
            return None
        if marker in (baseline.body or ""):
            return None

        in_body = marker in (second.body or "")
        cache_header = _cache_status(second)
        return self._create_vulnerability(
            title=f"Web cache poisoning via unkeyed header '{header}'",
            description=(
                f"A request carrying {header}: {poisoned_value} was followed by an identical request with no "
                f"header, and the response still contained the injected value in "
                f"{'the body' if in_body else 'a response header'}. The cache stored a response built from a "
                "header it does not key on."
            ),
            severity="high" if in_body else "medium",
            type="cache_poisoning",
            evidence={
                "url": trial_url,
                "header": header,
                "value": poisoned_value,
                "marker_in_body": in_body,
                "cache_status": cache_header,
                "snippet": (second.body or "")[:300],
                "oracle": "cache_survival",
            },
            confidence="firm" if cache_header else "tentative",
            remediation=(
                "Include every header the response depends on in the cache key (Vary), or strip/override "
                "client-supplied forwarding headers at the edge."
            ),
        )


def _with_buster(url: str, token: str) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query["sntl_cb"] = token
    return urlunparse(parsed._replace(query=urlencode(query)))


def _header_has(response: Response, marker: str) -> bool:
    return any(marker in str(value) for value in (response.headers or {}).values())


def _cache_status(response: Response) -> str:
    headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
    for name in ("x-cache", "cf-cache-status", "x-cache-status", "age", "x-served-by"):
        if name in headers:
            return f"{name}: {headers[name]}"
    return ""


def reflected_headers() -> list[str]:
    """Headers this engine tests; documented so the list is discoverable."""
    return list(POISON_HEADERS)


__all__ = ["CachePoisoningScanner", "POISON_HEADERS", "INJECTABLE_HEADERS"]
