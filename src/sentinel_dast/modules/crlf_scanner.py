"""
CRLF / header injection engine.

A reflected CRLF is only a finding when it reaches a **header**, not the body.
The old codebase had no header-injection module at all, so "reflected in body"
were the only available signal. This engine checks:

  * the marker appears in a response header the server built from the input
    (Location, Set-Cookie, X-*), not in the HTML body,
  * Host / X-Forwarded-Host values are echoed into absolute URLs or links,
    which is what makes cache poisoning and password-reset poisoning possible,
  * a body-only reflection is reported as *tentative* (the app may normalise it).

Header comparison is baseline-gated: a header that already carried the marker
before injection proves nothing.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Response, capture
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 10
# Headers whose values are commonly built from user input.
_CLIENT_ENCODED = ("query", "form", "multipart", "json")
_REFLECTIVE_HEADERS = ("location", "set-cookie", "content-location", "x-", "link", "refresh", "content-security-policy")


class CRLFScanner(BaseScanner):
    """CRLF and host-header injection engine."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "CRLFScanner"
        self.description = "CRLF/response-splitting and host-header injection detector"
        self.version = "1.0.0"
        self.capabilities = [
            "CRLF header injection",
            "Response splitting (Location/Set-Cookie)",
            "Unicode CRLF WAF bypass",
            "Host header reflection",
            "X-Forwarded-Host trust",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Test redirect-ish inputs and forwarding headers."""
        logger.info("CRLF scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=True,
                include_path=False,
            )
            redirectish = prioritise([p for p in surface.points if p.location != "header"], wanted_hints=("url",))[
                :MAX_POINTS
            ]
            header_points = [
                p for p in surface.points if p.location == "header" and p.name in ("Host", "X-Forwarded-Host")
            ]
            points = redirectish + header_points

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, point in enumerate(points):
                self._update_progress(
                    progress_callback, 10 + int(index / max(1, len(points)) * 85), f"Testing {point.label()}"
                )
                findings = await self._probe_point(point, baseline)
                vulnerabilities.extend(findings)
                if len(vulnerabilities) >= 3:
                    break

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"Tested {len(points)} inputs; {len(vulnerabilities)} header findings.",
                vulnerabilities,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("CRLF scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        found: list[Vulnerability] = []

        if point.location == "header":
            return await self._host_header_probe(point, baseline)

        candidates = payloads_for("crlf", limit=10)
        for record in candidates:
            # Payloads are stored URL-encoded (%0d%0a) for path use. A query or body
            # value is encoded by the HTTP client, so it gets the decoded CR/LF;
            # passing the encoded form would arrive as the literal text "%0d%0a".
            value = unquote(record.payload) if point.location in _CLIENT_ENCODED else record.payload
            spec = point.with_payload(value)
            response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
            if response.status == 0:
                continue

            marker = _marker_from(record.payload)
            header_hit = _header_contains(response, marker, baseline) or _injected_header_present(
                response, record.payload, baseline
            )

            # A body echo of the marker is not CRLF injection: the marker is part of
            # the payload, so every page that reflects input "reflects" it. Only the
            # marker landing in a *header* proves the CRLF was interpreted.
            if not header_hit:
                continue

            confidence = "firm"
            title = f"CRLF injection into a response header ({record.name})"
            found.append(
                self._create_vulnerability(
                    title=title,
                    description=(
                        f"{point.label()} put the injected marker into a response header. "
                        "Header placement is what allows response splitting and injected cookies."
                    ),
                    severity=record.severity,
                    type="crlf_injection",
                    evidence={
                        **point.to_dict(),
                        "payload": record.payload,
                        "marker": marker,
                        "in_header": header_hit,
                        "headers": {k: v for k, v in response.headers.items() if marker.lower() in str(v).lower()},
                        "request": spec.as_curl(),
                        "oracle": "header_reflection",
                    },
                    confidence=confidence,
                    remediation=(
                        "Strip CR/LF from any value written into a header. Framework helpers do this; manual "
                        "string concatenation into Location/Set-Cookie does not."
                    ),
                )
            )
            break

        return found

    async def _host_header_probe(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        record = payloads_for("crlf", tags=("host-header",), limit=1)
        if not record:
            return []
        value = record[0].payload
        spec = point.with_payload(value)
        response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
        if response.status == 0:
            return []

        marker = value.lower()
        header_hit = _header_contains(response, marker, baseline)
        body_hit = marker in (response.body or "").lower() and marker not in (baseline.body or "").lower()
        if not (header_hit or body_hit):
            return []

        return [
            self._create_vulnerability(
                title=f"Host header injection ({point.name})",
                description=(
                    f"The application trusts the client-supplied {point.name} value and uses it in "
                    f"{'a response header' if header_hit else 'the page (absolute URLs)'}."
                ),
                severity="medium",
                type="host_header_injection",
                evidence={
                    **point.to_dict(),
                    "payload": value,
                    "in_header": header_hit,
                    "in_body": body_hit,
                    "request": spec.as_curl(),
                    "oracle": "header_reflection",
                },
                confidence="firm" if header_hit else "tentative",
                remediation=(
                    "Use a configured canonical host for absolute URLs. Do not trust Host/X-Forwarded-Host "
                    "unless a proxy you control sets them."
                ),
            )
        ]


def _marker_from(payload: str) -> str:
    """Extract the token the payload injects, decoded enough to compare."""
    decoded = unquote(payload).lower()
    match = re.search(r"sentinel[-a-z0-9_]*", decoded)
    if match:
        return match.group(0)
    return decoded.strip()[-40:]


def _header_value(response: Response, name: str) -> str | None:
    wanted = name.lower()
    for key, value in (response.headers or {}).items():
        if str(key).lower() == wanted:
            return str(value)
    return None


def _injected_header_present(response: Response, payload: str, baseline: Response | None = None) -> bool:
    """True when a header line the payload injects comes back as a header of its own, value included."""
    lines = unquote(payload).replace("\r\n", "\n").replace("\r", "\n").split("\n")[1:]
    for line in lines:
        name, sep, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not name or not value or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name):
            continue
        if name.lower() in ("location", "set-cookie"):
            continue  # covered, with their own semantics, by _header_contains
        returned = _header_value(response, name)
        if returned is None or value.lower() not in returned.lower():
            continue
        if baseline is not None and _header_value(baseline, name) is not None:
            continue
        return True
    return False


def _header_contains(response: Response, marker: str, baseline: Response | None = None) -> bool:
    marker = marker.lower()
    for name, value in response.headers.items():
        lowered_name = name.lower()
        if not any(lowered_name == h or lowered_name.startswith(h) for h in _REFLECTIVE_HEADERS):
            continue
        if marker not in str(value).lower():
            continue
        if baseline is not None and marker in str(baseline.headers.get(name, "")).lower():
            continue
        return True
    return False


__all__ = ["CRLFScanner"]
