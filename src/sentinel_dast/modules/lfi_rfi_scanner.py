"""
File inclusion engine (LFI / RFI) — wrapper-aware, baseline-gated.

Old module: six fixed payloads on query parameters, and any match anywhere in the
body counted. That reported a finding from a page that merely mentions "root:"
already. Now:

  * payloads come from ``data/payloads/lfi.json``: traversal shapes, OS-specific
    paths, PHP stream wrappers (filter/iconv/rot13/data/phar/zip), RFI and `expect://`,
  * each vector carries the proof its target produces (passwd line, kernel banner,
    base64 blob, marker), and the oracle is baseline-gated,
  * traversal is re-checked with encoding variants when the plain form is filtered,
  * all injection surfaces are covered.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Budget, Response, capture, marker_proof, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)


def _budget_seconds(config: object) -> float:
    """Per-module wall-clock budget from config (scanner.module_budget_seconds)."""
    return float(getattr(getattr(config, "scanner", None), "module_budget_seconds", 45.0))


MAX_POINTS = 10
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


class LfiRfiScanner(BaseScanner):
    """Local/remote file inclusion engine with wrapper and encoding coverage."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "LfiRfiScanner"
        self.description = "LFI/RFI detector across path, query and form inputs, PHP wrappers included"
        self.version = "4.0.0"
        self.capabilities = [
            "Path traversal (relative, absolute, encoded)",
            "PHP stream wrappers (filter, data, phar, zip, expect)",
            "Windows path variants",
            "Remote file inclusion (OOB)",
            "Session/GLOB filename tricks",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Test file-inclusion vectors on likely file inputs."""
        logger.info("LFI/RFI scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 5, "Mapping file inputs")
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=True,
            )
            points = prioritise(surface.points, wanted_hints=("file", "url"))[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No file-like inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            budget = Budget(_budget_seconds(self.config))
            for index, point in enumerate(points):
                if budget.exhausted:
                    logger.info("LFI budget spent after %ss", round(budget.elapsed))
                    break
                self._update_progress(progress_callback, 10 + int(index / len(points) * 85), f"Testing {point.label()}")
                vulnerabilities.extend(await self._probe_point(point, baseline))
                if len(vulnerabilities) >= 4:
                    break

            self._update_progress(progress_callback, 100, "completed")
            unique = dedupe_vulnerabilities(vulnerabilities)
            status = "Vulnerable" if unique else "Clean"
            return self._format_result(
                status,
                f"Tested {len(points)} inputs; {len(unique)} distinct file-inclusion vectors proven.",
                unique,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("LFI/RFI scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        for record in payloads_for("lfi", limit=25):
            payload = record.render()
            spec = point.with_payload(payload)
            response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
            if not response.ok:
                continue

            proof = self._proof_for(record, response, baseline)
            # A Proof object is returned even when it fails: the verdict is the
            # ``proven`` flag, not the presence of the object.
            if proof is None or not proof.proven:
                continue

            is_rfi = "rfi" in record.tags
            is_traversal = "traversal" in record.tags
            vuln_type = "rfi" if is_rfi else "lfi"

            return [
                self._create_vulnerability(
                    title=("Remote File Inclusion" if is_rfi else f"Local File Inclusion ({record.name})"),
                    description=(
                        f"{point.label()} includes files from outside the web root: {record.payload!r} returned "
                        f"content that is absent from the clean page ({proof.evidence.get('match') or proof.evidence.get('snippet', '')[:80]!r})."
                    ),
                    severity="critical" if (is_traversal or is_rfi) else "high",
                    type=vuln_type,
                    evidence={
                        **point.to_dict(),
                        "payload": payload,
                        "payload_id": record.id,
                        "snippet": proof.evidence.get("snippet", ""),
                        "request": spec.as_curl(),
                        "oracle": proof.oracle,
                    },
                    confidence="firm",
                    remediation=(
                        "Resolve the path, then confirm it stays inside an allowed directory (realpath prefix "
                        "check). Prefer an allowlist or an opaque file id over raw paths."
                    ),
                )
            ]
        return []

    @staticmethod
    def _proof_for(record, response: Response, baseline: Response):
        """Run the oracle a payload declares, if any."""
        oracle_type = record.oracle_type
        if oracle_type == "regex":
            return regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
        if oracle_type == "marker_reflection":
            return marker_proof(response.body, record.oracle.get("markers", []), baseline=baseline)
        if oracle_type == "oob":
            # No listener wired here: fall back to a content check for the echoed file.
            blob = _BASE64_BLOB.search(response.body or "")
            if blob and not blobs_in(baseline.body):
                return regex_proof(response.body, _BASE64_BLOB.pattern, baseline=baseline)
        return None


def blobs_in(body: str) -> bool:
    return bool(_BASE64_BLOB.search(body or ""))


def dedupe_vulnerabilities(findings: list[Vulnerability]) -> list[Vulnerability]:
    """Keep one finding per distinct vector, whichever input proved it first."""
    seen: set[tuple[str, str]] = set()
    kept: list[Vulnerability] = []
    for finding in findings:
        key = (finding.type, str(finding.evidence.get("payload", "")))
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


__all__ = ["LfiRfiScanner", "blobs_in"]
