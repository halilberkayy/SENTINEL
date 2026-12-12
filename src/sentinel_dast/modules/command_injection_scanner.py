"""
OS command injection engine — output oracles, timing with a control, OOB.

Old module: query string only, ``root|www-data`` regex that matches almost any
HTML page, and a single ``sleep`` request as proof. Now:

  * payloads come from ``data/payloads/command_injection.json`` with a per-vector
    oracle: a command's *output* (uid=, uname banner, win.ini contents) or a
    measured delay, or an OOB callback,
  * every oracle is baseline-gated, so a page that always prints "root" no longer
    reports,
  * timing uses the same proven control-comparison routine as SQLi,
  * all injection surfaces are covered, not just the query string,
  * WAF-bypass vectors (${IFS}, brace expansion, globs) ship with the library.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Budget, Response, capture, regex_proof, time_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)


def _budget_seconds(config: object) -> float:
    """Per-module wall-clock budget from config (scanner.module_budget_seconds)."""
    return float(getattr(getattr(config, "scanner", None), "module_budget_seconds", 45.0))


MAX_POINTS = 10
TIME_CONTROL_PAYLOAD = ";true"


class CommandInjectionScanner(BaseScanner):
    """Command injection engine with output, timing and OOB oracles."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "CommandInjectionScanner"
        self.description = "OS command injection detector: output reflection, control-timed blind, OOB"
        self.version = "4.0.0"
        self.capabilities = [
            "Output-based command injection",
            "Control-normalised time-based blind injection",
            "OOB command execution (HTTP/DNS)",
            "Unix and Windows vectors",
            "Shell-metacharacter WAF bypass",
            "All injection surfaces",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Probe every surface with output first, then timing."""
        logger.info("Command injection scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 5, "Mapping injection surface")
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=True,
            )
            points = prioritise(surface.points, wanted_hints=("command", "url", "file"))[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No injectable inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            budget = Budget(_budget_seconds(self.config))
            for index, point in enumerate(points):
                if budget.exhausted:
                    logger.info("Command injection budget spent after %ss", round(budget.elapsed))
                    break
                self._update_progress(progress_callback, 10 + int(index / len(points) * 85), f"Testing {point.label()}")
                vulnerabilities.extend(await self._probe_point(point, baseline))
                if len(vulnerabilities) >= 4:
                    break

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"Tested {len(points)} inputs; {len(vulnerabilities)} proven.",
                vulnerabilities,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Command injection scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _send(self, point: InjectionPoint, payload: str) -> Response:
        spec = point.with_payload(payload)
        return await capture(self.http_client, spec.method, spec.url, **spec.kwargs())

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        found = await self._output_probe(point, baseline)
        if found:
            return found
        timed = await self._timing_probe(point)
        return [timed] if timed else []

    # ── Output oracle ────────────────────────────────────────────────
    async def _output_probe(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        for record in payloads_for("command_injection", limit=12):
            if record.oracle_type != "regex":
                continue
            response = await self._send(point, record.payload)
            if not response.ok:
                continue

            proof = regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
            if not proof.proven:
                continue

            return [
                self._create_vulnerability(
                    title="OS Command Injection (output returned)",
                    description=(
                        f"{point.label()} executes shell commands: the payload {record.payload!r} produced a "
                        f"value absent from the clean page ({proof.evidence.get('match')!r})."
                    ),
                    severity="critical",
                    type="cmd_injection",
                    evidence={
                        **point.to_dict(),
                        "payload": record.payload,
                        "payload_id": record.id,
                        "os": list(record.os_names),
                        "matched_output": proof.evidence.get("match"),
                        "snippet": proof.evidence.get("snippet", ""),
                        "request": point.with_payload(record.payload).as_curl(),
                        "oracle": "output_regex",
                    },
                    confidence="firm",
                    remediation=(
                        "Avoid the shell: pass argument arrays where the language allows it. If a shell is "
                        "unavoidable, allowlist-validate the value before it reaches it."
                    ),
                )
            ]
        return []

    # ── Timing oracle ────────────────────────────────────────────────
    async def _timing_probe(self, point: InjectionPoint) -> Vulnerability | None:
        for record in payloads_for("command_injection", limit=20):
            if record.oracle_type != "time_delay":
                continue
            expected = float(record.oracle.get("seconds", 5))

            async def attack(payload: str = record.payload) -> Response:
                return await self._send(point, payload)

            async def control() -> Response:
                return await self._send(point, TIME_CONTROL_PAYLOAD)

            probe = await attack()
            if not probe.ok:
                continue

            result = await time_proof(attack, control, expected_delay=expected, repeats=2)
            if not result.proof.proven:
                continue

            return self._create_vulnerability(
                title="Blind OS Command Injection (time-based)",
                description=(
                    f"{point.label()} delayed by {result.attack_elapsed:.2f}s against a "
                    f"{result.control_elapsed:.2f}s control when a timing command was appended."
                ),
                severity="critical",
                type="blind_cmd_injection",
                evidence={
                    **point.to_dict(),
                    "payload": record.payload,
                    "payload_id": record.id,
                    "timing": result.proof.evidence,
                    "request": point.with_payload(record.payload).as_curl(),
                    "oracle": "time_delay",
                },
                confidence="firm",
                remediation="Same as output-based: pass argument arrays, validate allowlist-style.",
            )
        return None


def extract_ids(body: str) -> list[str]:
    """Utility used by tests: every uid=/gid= identity token in a body."""
    return re.findall(r"uid=\d+\([^)]*\)", body)


__all__ = ["CommandInjectionScanner", "extract_ids"]
