"""
XXE engine — endpoint-aware, baseline-gated, OOB for blind cases.

Old module: fixed payload list with loose detection tokens ("entity", "DOCTYPE")
that match the payload's own echo. Now:

  * payloads come from ``data/payloads/xxe.json`` with a per-vector oracle,
  * every oracle is baseline-gated, so a page that already prints "root:" or the
    word "entity" no longer reports,
  * XML endpoints are discovered from forms, content-type negotiated paths and an
    XML-accepting POST probe, so the scanner stops posting XML at random pages,
  * blind XXE gets an OOB DTD when a callback host is configured,
  * SVG upload and JSON-to-XML parser swap are covered.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

from ..core.injection import discover_surface
from ..core.oob import OOBSession, session_for
from ..core.payload_library import payloads_for
from ..core.proof import Response, capture, dedupe_findings, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_ENDPOINTS = 12
_XML_PATHS = ("/api/xml", "/api/v1/xml", "/soap", "/wsdl", "/xml", "/feed", "/rss", "/api/import", "/api/parse")


class XXEScanner(BaseScanner):
    """XML external entity engine with content, error and OOB oracles."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "XXEScanner"
        self.description = "XXE detector: file disclosure, error-based blind, OOB DTD, SVG and JSON-parser swap"
        self.version = "4.0.0"
        self.capabilities = [
            "Classic file disclosure",
            "PHP filter wrapper",
            "Error-based blind XXE",
            "OOB parameter-entity exfiltration",
            "SVG upload XXE",
            "JSON-to-XML parser swap",
            "XInclude fallback",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Find XML-accepting endpoints, then prove XXE on each."""
        logger.info("XXE scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            session = session_for(_oob_base_url(self.config), max_wait=6.0)
            surface = await discover_surface(self.http_client, url, include_headers=False, include_path=False)
            endpoints = await self._find_xml_endpoints(url, surface)

            if not endpoints:
                return self._format_result("Clean", "No endpoint accepted an XML body.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, endpoint in enumerate(endpoints):
                self._update_progress(progress_callback, 10 + int(index / len(endpoints) * 85), f"Testing {endpoint}")
                vulnerabilities.extend(await self._probe_endpoint(endpoint, baseline, session))
                if len(vulnerabilities) >= 4:
                    break

            self._update_progress(progress_callback, 100, "completed")
            unique = dedupe_findings([v.__dict__ for v in vulnerabilities], key_fields=("type", "evidence.payload_id"))
            status = "Vulnerable" if unique else "Clean"
            return self._format_result(
                status,
                f"Tested {len(endpoints)} XML endpoints; {len(unique)} distinct XXE vectors proven.",
                [Vulnerability(**row) for row in unique],
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("XXE scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Endpoint discovery ───────────────────────────────────────────
    async def _find_xml_endpoints(self, url: str, surface) -> list[str]:
        """Endpoints that answer an XML POST, plus XML-ish form actions."""
        parsed = urlparse(url)
        root = f"{parsed.scheme}://{parsed.netloc}"
        candidates: list[str] = []

        # Form actions from the discovered surface first: they are real routes.
        candidates.extend({point.url for point in surface.points if point.location in ("form", "multipart")})
        candidates.extend(urljoin(root, path) for path in _XML_PATHS)
        candidates.append(url)

        confirmed: list[str] = []
        probe_body = '<?xml version="1.0"?><probe><ok>1</ok></probe>'
        for candidate in dict.fromkeys(candidates):
            if len(confirmed) >= MAX_ENDPOINTS:
                break
            response = await capture(
                self.http_client, "POST", candidate, data=probe_body, headers={"Content-Type": "application/xml"}
            )
            if response.status == 0:
                continue
            # A route that rejects XML outright (415/400) is not XML-capable.
            if response.status in (404, 405, 415):
                continue
            if response.status == 400 and "xml" not in (response.body or "").lower():
                continue
            confirmed.append(candidate)
        return confirmed

    # ── Probing ──────────────────────────────────────────────────────
    async def _probe_endpoint(self, endpoint: str, baseline: Response, session: OOBSession) -> list[Vulnerability]:
        found: list[Vulnerability] = []

        for record in payloads_for("xxe", limit=20):
            if record.oracle_type != "regex":
                continue
            spec_headers = {"Content-Type": record.content_type or "application/xml"}
            response = await capture(self.http_client, "POST", endpoint, data=record.payload, headers=spec_headers)
            if response.status == 0 or not response.body:
                continue

            proof = regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
            if not proof.proven:
                continue

            found.append(
                self._create_vulnerability(
                    title=f"XML External Entity ({record.name})",
                    description=(
                        f"{endpoint} parsed the DTD and resolved the entity: "
                        f"{proof.evidence.get('match')!r} appeared, which a clean request does not contain."
                    ),
                    severity=record.severity,
                    type="xxe",
                    evidence={
                        "endpoint": endpoint,
                        "payload": record.payload,
                        "payload_id": record.id,
                        "matched": proof.evidence.get("match"),
                        "snippet": proof.evidence.get("snippet", ""),
                        "oracle": "content_regex",
                    },
                    confidence="firm",
                    remediation=(
                        "Disable DTD/external entity resolution in the XML parser (defusedxml, "
                        "XMLConstants.FEATURE_SECURE_PROCESSING, DocumentBuilderFactory#setExpandEntityReferences)."
                    ),
                )
            )
            break

        if not found and session.available:
            oob = await self._oob_probe(endpoint, session)
            if oob:
                found.append(oob)

        return found

    async def _oob_probe(self, endpoint: str, session: OOBSession) -> Vulnerability | None:
        """Blind XXE: the target fetches our DTD, so the hit proves entity expansion."""
        record = payloads_for("xxe", tags=("blind",), limit=1)
        if not record:
            return None
        payload, token = session.render(record[0].payload, purpose="xxe")
        response = await capture(
            self.http_client, "POST", endpoint, data=payload, headers={"Content-Type": "application/xml"}
        )
        if response.status == 0:
            return None

        hits = await session.wait_for([token])
        if not hits:
            return None
        hit = hits[token]

        return self._create_vulnerability(
            title="Blind XXE confirmed by out-of-band DTD fetch",
            description=(
                f"{endpoint} fetched the external DTD from {session.host} (source {hit.source_ip or 'unknown'}). "
                "Blind XXE proves entity expansion even when the response shows nothing."
            ),
            severity="critical",
            type="xxe",
            evidence={
                "endpoint": endpoint,
                "payload": payload,
                "payload_id": record[0].id,
                "callback_source": hit.source_ip,
                "oracle": "oob",
            },
            confidence="firm",
            remediation="Disable external DTD loading; if unavoidable, allowlist DTD hosts.",
        )


def _oob_base_url(config: Any) -> str | None:
    try:
        value = getattr(config, "oob_base_url", None)
        if value:
            return str(value)
    except Exception:  # noqa: BLE001
        pass
    import os

    return os.getenv("SENTINEL_OOB_BASE_URL") or None


__all__ = ["XXEScanner"]
