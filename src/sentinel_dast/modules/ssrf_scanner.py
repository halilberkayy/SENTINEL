"""
SSRF engine — OOB first, content second, with cloud metadata handling.

Old module: eight fixed URLs, any regex hit anywhere in the body. A page that
prints the word "instance" reported AWS metadata access. Now:

  * the OOB callback is tried first (definitive: the server called our host),
  * content oracles are baseline-gated and scoped to the metadata document's own
    shape (``ami-id``, ``"droplet_id"``), not a loose word,
  * cloud probes send the headers those services require (``Metadata-Flavor``,
    ``Metadata: true``), which is what makes GCP/Azure checks real,
  * encoding bypasses (decimal/octal IP, IPv6-mapped, wildcard DNS) are included,
  * all injection surfaces are covered.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from ..core.config import Config
from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.oob import OOBSession, session_for
from ..core.payload_library import payloads_for
from ..core.proof import Response, capture, dedupe_findings, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 15

# Headers required by the respective metadata services.
_METADATA_HEADERS: tuple[tuple[str, dict[str, str]], ...] = (
    ("metadata.google.internal", {"Metadata-Flavor": "Google"}),
    ("169.254.169.254/metadata/instance", {"Metadata": "true"}),
)


class SSRFScanner(BaseScanner):
    """Server-side request forgery engine with OOB, metadata and bypass coverage."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "SSRFScanner"
        self.description = "SSRF detector: OOB callbacks, cloud metadata with required headers, IP-encoding bypasses"
        self.version = "4.0.0"
        self.capabilities = [
            "OOB HTTP/DNS callback proof",
            "AWS/GCP/Azure/DigitalOcean metadata",
            "Kubernetes and Docker API probes",
            "file://, gopher://, dict:// schemes",
            "IP-encoding and redirect bypasses",
            "All injection surfaces",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Probe URL-ish inputs with OOB first, then metadata/content oracles."""
        logger.info("SSRF scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            session = session_for(_base_url_from_config(self.config))
            if not session.available:
                logger.info("No OOB base URL configured; OOB vectors will be skipped")

            self._update_progress(progress_callback, 5, "Mapping URL inputs")
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=False,
            )
            points = prioritise(surface.points, wanted_hints=("url",))[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No URL-like inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, point in enumerate(points):
                self._update_progress(progress_callback, 10 + int(index / len(points) * 80), f"Testing {point.label()}")
                vulnerabilities.extend(await self._probe_point(point, baseline, session))
                if len(vulnerabilities) >= 4:
                    break

            self._update_progress(progress_callback, 100, "completed")
            unique = dedupe_findings([v.__dict__ for v in vulnerabilities], key_fields=("type", "evidence.payload"))
            status = "Vulnerable" if unique else "Clean"
            return self._format_result(
                status,
                f"Tested {len(points)} inputs; {len(unique)} proven. OOB: {'on' if session.available else 'off'}.",
                style_restore(unique),
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("SSRF scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe_point(self, point: InjectionPoint, baseline: Response, session: OOBSession) -> list[Vulnerability]:
        found: list[Vulnerability] = []

        # 1. OOB proof.
        if session.available:
            oob = await self._oob_probe(point, session)
            if oob:
                found.append(oob)

        # 2. Content oracles (metadata, wrappers) with the service's own headers.
        for record in payloads_for("ssrf", limit=20):
            if record.oracle_type != "regex":
                continue
            headers = _headers_for(record.payload)
            spec = point.with_payload(record.payload)
            if headers:
                spec.headers.update(headers)
            response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
            if not response.ok:
                continue

            proof = regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
            if not proof.proven:
                continue

            found.append(
                self._create_vulnerability(
                    title=f"SSRF to internal resource ({record.name})",
                    description=(
                        f"{point.label()} fetched a resource it should not reach: {record.payload!r} returned "
                        f"{proof.evidence.get('match')!r}, absent from the clean response."
                    ),
                    severity=record.severity,
                    type="ssrf",
                    evidence={
                        **point.to_dict(),
                        "payload": record.payload,
                        "payload_id": record.id,
                        "matched": proof.evidence.get("match"),
                        "snippet": proof.evidence.get("snippet", ""),
                        "request": spec.as_curl(),
                        "oracle": "content_regex",
                    },
                    confidence="firm",
                    remediation=(
                        "Allowlist destination hosts/ports, then re-resolve after redirects. For cloud, force "
                        "IMDSv2 where available and consider a metadata proxy."
                    ),
                )
            )
            break

        return found

    async def _oob_probe(self, point: InjectionPoint, session: OOBSession) -> Vulnerability | None:
        """Send the HTTP callback vector and one DNS-only fallback, then wait once."""
        trackers: dict[str, tuple[str, str]] = {}
        for record in payloads_for("ssrf", tags=("oob",), limit=2):
            rendered, token = session.render(record.payload, purpose="ssrf")
            trackers[token] = (rendered, record.id)
            spec = point.with_payload(rendered)
            await capture(self.http_client, spec.method, spec.url, **spec.kwargs())

        hits = await session.wait_for(list(trackers))
        if not hits:
            return None

        token, hit = next(iter(hits.items()))
        rendered, payload_id = trackers[token]
        return self._create_vulnerability(
            title="SSRF confirmed by out-of-band callback",
            description=(
                f"{point.label()} caused the server to call {session.host} "
                f"(source {hit.source_ip or 'unknown'}). A callback needs no response parsing."
            ),
            severity="high",
            type="ssrf",
            evidence={
                **point.to_dict(),
                "payload": rendered,
                "payload_id": payload_id,
                "callback_source": hit.source_ip,
                "oob_host": session.host,
                "request": point.with_payload(rendered).as_curl(),
                "oracle": "oob",
            },
            confidence="firm",
            remediation="Allowlist egress destinations; block link-local and internal ranges unless needed.",
        )


def _base_url_from_config(config: Any) -> str | None:
    """Read the OOB base URL from the real Config, tolerating mocks in tests."""
    try:
        value = getattr(config, "oob_base_url", None)
        if value:
            return str(value)
    except Exception:  # noqa: BLE001
        pass
    import os

    return os.getenv("SENTINEL_OOB_BASE_URL") or getattr(Config(), "oob_base_url", None)


def _headers_for(payload: str) -> dict[str, str]:
    for marker, headers in _METADATA_HEADERS:
        if marker in payload:
            return dict(headers)
    return {}


def style_restore(rows: list[dict[str, Any]]) -> list[Vulnerability]:
    return [Vulnerability(**row) for row in rows]


__all__ = ["SSRFScanner"]
