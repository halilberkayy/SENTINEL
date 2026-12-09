"""
Passive AI/LLM & Modern Cloud-Native Surface Exposure Scanner (Defensive — Free).

Checks modern 2025/2026 web & AI application exposure without sending any attack payloads:
  - Unauthenticated AI/LLM & MCP endpoints (/v1/models, /api/tags, /mcp, /.well-known/ai-plugin.json, /llms.txt)
  - Exposed observability & debug surfaces (/metrics, /actuator/health, /actuator/env, /debug/pprof)
  - Modern browser isolation headers (Cross-Origin-Embedder-Policy, Cross-Origin-Opener-Policy)
  - Maps findings directly to OWASP Top 10:2025 and OWASP LLM Top 10:2025
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)

_AI_AND_MODERN_PROBES: list[tuple[str, str, str, str, tuple[str, ...], str]] = [
    (
        "/v1/models",
        "Unauthenticated OpenAI-Compatible LLM Models Endpoint Exposed",
        "high",
        "CWE-306",
        ('"object"', '"data"', '"id"'),
        "Require bearer token authentication on LLM inference gateways (OWASP LLM02 / LLM06).",
    ),
    (
        "/api/tags",
        "Unauthenticated Ollama Model Inventory Endpoint Exposed",
        "high",
        "CWE-306",
        ('"models"', '"digest"'),
        "Bind Ollama to 127.0.0.1 or place it behind an authenticated reverse proxy (OWASP LLM06).",
    ),
    (
        "/mcp",
        "Publicly Reachable Model Context Protocol (MCP) Endpoint",
        "medium",
        "CWE-284",
        ("jsonrpc", "mcp", "text/event-stream"),
        "Enforce OAuth/API-key authentication and strict tool-scope allowlists on MCP servers (OWASP LLM03).",
    ),
    (
        "/.well-known/ai-plugin.json",
        "AI Plugin Manifest Publicly Exposed",
        "info",
        "CWE-200",
        ("schema_version", "name_for_model"),
        "Review exposed AI plugin manifest to ensure no internal endpoints or sensitive instructions are disclosed (OWASP LLM08).",
    ),
    (
        "/metrics",
        "Unauthenticated Prometheus /metrics Endpoint Exposed",
        "medium",
        "CWE-200",
        ("# help ", "# type ", "process_cpu_seconds_total"),
        "Restrict /metrics to internal monitoring subnets or require authentication (OWASP A02:2025).",
    ),
    (
        "/actuator/env",
        "Spring Boot Actuator /actuator/env Exposed",
        "critical",
        "CWE-200",
        ("propertysources", "activeprofiles"),
        "Disable /actuator/env externally and restrict management endpoints to localhost (OWASP A02:2025).",
    ),
    (
        "/debug/pprof/",
        "Go Runtime /debug/pprof Profiling Surface Exposed",
        "high",
        "CWE-215",
        ("goroutine", "heap", "profiles:"),
        "Remove net/http/pprof from public routers or bind profiling to a private internal port (OWASP A02:2025).",
    ),
]


class AISurfaceScanner(BaseScanner):
    """Passive defensive scanner for 2025/2026 AI/LLM, MCP, and cloud-native observability exposure."""

    def __init__(self, config: Any, http_client: Any) -> None:
        super().__init__(config, http_client)
        self.name = "AISurfaceScanner"
        self.description = (
            "Passive audit for exposed AI/LLM/MCP endpoints, observability/debug surfaces, and 2026 isolation posture"
        )
        self.version = "1.0.0"
        self.author = "SENTINEL Team"
        self.capabilities = [
            "OWASP LLM Top 10:2025 Passive Exposure Check",
            "MCP & Inference Gateway Auth Check",
            "Observability & Runtime Debug Exposure Audit (/metrics, /pprof, /actuator)",
            "Cross-Origin Isolation Header Check (COEP/COOP)",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Run passive GET checks for AI/LLM and modern cloud-native exposure."""
        base = url.rstrip("/")
        vulnerabilities: list[dict[str, Any]] = []
        checked_paths: list[str] = []

        self._update_progress(progress_callback, 10, "Checking modern AI/LLM and cloud-native endpoints")

        for idx, (path, title, severity, cwe_id, markers, remediation) in enumerate(_AI_AND_MODERN_PROBES, start=1):
            target = f"{base}{path}"
            checked_paths.append(path)
            resp = await self.http_client.get(target)
            if resp is None or resp.status != 200:
                continue

            body = getattr(resp, "text_content", "") or ""
            if not body and hasattr(resp, "text"):
                try:
                    body = await resp.text()
                except Exception:
                    body = ""
            content_type = (resp.headers.get("Content-Type") or "").lower()
            haystack = f"{content_type}\n{body[:4000]}".lower()

            if any(marker.lower() in haystack for marker in markers):
                vulnerabilities.append(
                    self._create_vulnerability(
                        title=title,
                        description=f"Passive GET {target} returned HTTP 200 with verifiable service signature.",
                        severity=severity,
                        type="ai_or_cloud_surface_exposure",
                        evidence={"url": target, "status": resp.status, "content_type": content_type},
                        remediation=remediation,
                        cwe_id=cwe_id,
                    )
                )
            pct = 10 + int((idx / len(_AI_AND_MODERN_PROBES)) * 75)
            self._update_progress(progress_callback, pct, f"Checked {path}")

        # Passive modern isolation header check on root
        root_resp = await self.http_client.get(f"{base}/")
        if root_resp is not None and root_resp.status == 200:
            hdrs = {k.lower(): v for k, v in root_resp.headers.items()}
            if "cross-origin-embedder-policy" not in hdrs and "cross-origin-opener-policy" not in hdrs:
                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Missing Cross-Origin Isolation Headers (COOP / COEP)",
                        description="Target does not advertise Cross-Origin-Opener-Policy or Cross-Origin-Embedder-Policy.",
                        severity="info",
                        type="missing_isolation_headers",
                        evidence={"url": f"{base}/", "status": root_resp.status},
                        remediation="Consider setting Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Embedder-Policy: require-corp where compatible.",
                        cwe_id="CWE-693",
                    )
                )

        self._update_progress(progress_callback, 100, "completed")
        status = "Vulnerable" if vulnerabilities else "Clean"
        return self._format_result(
            status,
            f"AI/Cloud surface audit completed with {len(vulnerabilities)} finding(s)",
            vulnerabilities,
            evidence={"checked_paths": checked_paths, "count": len(vulnerabilities)},
        )
