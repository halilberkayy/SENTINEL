"""
Nuclei Integration Module — Active template-based vulnerability scanning via ProjectDiscovery Nuclei.

Licensed offensive module: executes real Nuclei templates against authorized targets
and parses structured JSONL findings (CVE, CWE, CVSS, matched URL, remediation).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)


def parse_nuclei_jsonl(raw_output: str) -> list[dict[str, Any]]:
    """Parse ProjectDiscovery Nuclei JSONL output into structured vulnerability dicts."""
    findings: list[dict[str, Any]] = []
    for line in raw_output.splitlines():
        clean = line.strip()
        if not clean.startswith("{"):
            continue
        try:
            item = json.loads(clean)
        except json.JSONDecodeError:
            continue

        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        template_id = str(item.get("template-id") or item.get("templateID") or "nuclei-template")
        name = str(info.get("name") or template_id)
        severity = str(info.get("severity") or "info").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "info"

        matched_at = str(item.get("matched-at") or item.get("host") or "")
        cwe_list = classification.get("cwe-id") or []
        cwe_id = str(cwe_list[0]) if isinstance(cwe_list, list) and cwe_list else str(cwe_list or "CWE-200")
        cve_list = classification.get("cve-id") or []
        cvss_score = classification.get("cvss-score")
        cvss_metrics = classification.get("cvss-metrics") or ""

        findings.append(
            {
                "title": f"Nuclei [{template_id}]: {name}",
                "description": str(
                    info.get("description") or f"Nuclei template '{template_id}' matched on {matched_at}."
                ),
                "severity": severity,
                "type": f"nuclei_{template_id}",
                "cwe_id": cwe_id,
                "cvss_score": float(cvss_score) if isinstance(cvss_score, int | float) else 0.0,
                "cvss_vector": str(cvss_metrics),
                "remediation": str(
                    info.get("remediation") or "Review the matched template advisory and patch the affected component."
                ),
                "references": list(info.get("reference") or []) if isinstance(info.get("reference"), list) else [],
                "evidence": {
                    "template_id": template_id,
                    "matched_at": matched_at,
                    "matcher_name": item.get("matcher-name", ""),
                    "extracted_results": item.get("extracted-results", []),
                    "cve_ids": cve_list,
                    "tags": info.get("tags", []),
                },
            }
        )
    return findings


class NucleiScanner(BaseScanner):
    """ProjectDiscovery Nuclei active template vulnerability scanner."""

    def __init__(self, config: Any, http_client: Any) -> None:
        super().__init__(config, http_client)
        self.name = "NucleiScanner"
        self.description = (
            "Template-based active vulnerability scanning via ProjectDiscovery Nuclei (CVE, misconfig, exposure)"
        )
        self.version = "1.0.0"
        self.author = "SENTINEL Team"
        self.capabilities = [
            "CVE Template Scanning",
            "Exposure & Misconfiguration Detection",
            "Takeover & Default Panel Detection",
            "Structured JSONL Evidence Parsing",
        ]

    async def scan(
        self,
        url: str,
        progress_callback: Callable | None = None,
        severity: str = "critical,high,medium,low",
        tags: str | None = None,
    ) -> dict[str, Any]:
        """Execute Nuclei against the authorized target URL."""
        from ..utils.command_runner import ExternalCommandRunner

        parsed = urlparse(url)
        if not parsed.scheme:
            url = f"https://{url}"

        runner = ExternalCommandRunner(timeout=600)
        if not runner.check_tool_available("nuclei"):
            return self._format_result(
                "Skipped",
                "Nuclei is not installed. Install with: brew install nuclei or go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
                [],
            )

        self._update_progress(progress_callback, 10, "Starting Nuclei active template scan")
        args = ["-u", url, "-jsonl", "-silent", "-nc", "-severity", severity, "-rl", "25"]
        if tags:
            args.extend(["-tags", tags])

        try:
            result = await runner.run_tool("nuclei", args)
            if not result.tool_available:
                return self._format_result("Skipped", "Nuclei not available", [])

            parsed_findings = parse_nuclei_jsonl(result.stdout)
            vulnerabilities = [
                self._create_vulnerability(
                    title=f["title"],
                    description=f["description"],
                    severity=f["severity"],
                    type=f["type"],
                    evidence=f["evidence"],
                    remediation=f["remediation"],
                    cwe_id=f["cwe_id"],
                )
                for f in parsed_findings
            ]

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"Nuclei scan completed with {len(vulnerabilities)} finding(s)",
                vulnerabilities,
                evidence={"target": url, "severity_filter": severity, "count": len(vulnerabilities)},
            )
        except Exception as exc:
            logger.error("Nuclei scan failed on %s: %s", url, exc)
            return self._format_result("Error", f"Nuclei execution error: {exc}", [])
