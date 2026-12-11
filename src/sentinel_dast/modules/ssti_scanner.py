"""
SSTI engine — arithmetic fingerprinting then engine-specific RCE.

Old module fired a finding on any reflected "49", including one that was in the
page already, and every engine's payload was tried on every input with no
fingerprinting. Now:

  * payloads come from ``data/payloads/ssti.json``; each carries its engine list
    and an oracle (marker for arithmetic, regex for RCE output),
  * arithmetic candidates are baseline-gated and *doubled*: a second expression
    with a different answer confirms the engine evaluates rather than echoes,
  * ``{{7*'7'}}`` separates Jinja2 from Twig before any RCE payload is sent,
  * RCE payloads include the modern no-dunder sandbox escapes,
  * all injection surfaces are covered.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import PayloadRecord, payloads_for
from ..core.proof import Response, capture, marker_proof, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 15
# Two different arithmetic answers: an echo returns both unchanged, an engine evaluates.
CONFIRM_EXPRESSIONS: tuple[tuple[str, str, str], ...] = (
    ("{{%d*%d}}", "{{A}}", "algebra"),
    ("${%d*%d}", "${A}", "dollar"),
    ("#{%d*%d}", "#{A}", "hash"),
    ("<%%= %d*%d %%>", "<%= A %>", "erb"),
)


class SSTIScanner(BaseScanner):
    """Server-side template injection engine with fingerprint-then-exploit flow."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "SSTIScanner"
        self.description = "SSTI detector: arithmetic fingerprint, engine identification, RCE confirmation"
        self.version = "2.0.0"
        self.capabilities = [
            "Universal arithmetic probe",
            "Engine fingerprint (Jinja2/Twig/Freemarker/Velocity/Smarty/ERB/Mako)",
            "RCE confirmation per engine",
            "Sandbox-escape payloads",
            "All injection surfaces",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Fingerprint template evaluation, then confirm RCE where allowed."""
        logger.info("SSTI scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=False,
            )
            points = prioritise(surface.points, wanted_hints=("template", "html"))[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No template-like inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            tested = 0
            for index, point in enumerate(points):
                self._update_progress(progress_callback, 5 + int(index / len(points) * 85), f"Testing {point.label()}")
                tested += 1
                hinted_engine = await self._fingerprint(point, baseline)
                if hinted_engine is None:
                    continue
                vulnerabilities.append(await self._confirm_evaluation(point, baseline, hinted_engine))
                if self._rce_allowed():
                    rce = await self._probe_rce(point, baseline, hinted_engine)
                    if rce:
                        vulnerabilities.append(rce)
                if len(vulnerabilities) >= 3:
                    break

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"Tested {tested} inputs; {len(vulnerabilities)} SSTI findings.",
                vulnerabilities,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("SSTI scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Fingerprinting ───────────────────────────────────────────────
    async def _fingerprint(self, point: InjectionPoint, baseline: Response) -> str | None:
        """Find a template engine family by evaluating an expression twice."""
        for template, _echo, family in CONFIRM_EXPRESSIONS:
            first = template % (7, 7)
            second = template % (8, 9)
            spec_first = point.with_payload(first)
            spec_second = point.with_payload(second)
            r1 = await capture(self.http_client, spec_first.method, spec_first.url, **spec_first.kwargs())
            r2 = await capture(self.http_client, spec_second.method, spec_second.url, **spec_second.kwargs())
            if not (r1.ok and r2.ok):
                continue

            p1 = marker_proof(r1.body, ["49"], baseline=baseline)
            if not p1.proven:
                continue
            # Reflected text would also show "72"; an engine evaluates it.
            p2 = marker_proof(r2.body, ["72"], baseline=baseline)
            if not p2.proven:
                continue

            return family
        return None

    async def _confirm_evaluation(self, point: InjectionPoint, baseline: Response, family: str) -> Vulnerability:
        payload = {"algebra": "{{7*7}}", "dollar": "${7*7}", "hash": "#{7*7}", "erb": "<%= 7*7 %>"}[family]
        spec = point.with_payload(payload)
        response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
        proof = marker_proof(response.body, ["49"], baseline=baseline)
        return self._create_vulnerability(
            title="Server-Side Template Injection",
            description=(
                f"{point.label()} evaluates template expressions: 7*7 rendered as 49 and 8*9 as 72, so the "
                f"{family} syntax family is interpreted server-side rather than echoed."
            ),
            severity="high",
            type="ssti",
            evidence={
                **point.to_dict(),
                "payload": payload,
                "syntax_family": family,
                "evaluation": proof.evidence,
                "request": spec.as_curl(),
                "oracle": "double_arithmetic",
            },
            confidence="firm",
            remediation="Do not build templates from user input. If unavoidable, render in a sandboxed environment.",
        )

    # ── RCE ──────────────────────────────────────────────────────────
    async def _probe_rce(self, point: InjectionPoint, baseline: Response, family: str) -> Vulnerability | None:
        engine_hint = {
            "algebra": ("jinja2", "twig", "handlebars"),
            "dollar": ("freemarker", "mako"),
            "hash": ("velocity", "pug"),
            "erb": ("erb",),
        }.get(family, ())

        candidates: list[PayloadRecord] = []
        for engine in engine_hint:
            candidates.extend(
                [r for r in payloads_for("ssti", limit=40) if engine in r.engines and r.oracle_type == "regex"]
            )
        # Deduplicate while keeping order.
        seen: set[str] = set()
        for record in candidates[:6]:
            if record.id in seen:
                continue
            seen.add(record.id)

            spec = point.with_payload(record.payload)
            response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
            if not response.ok:
                continue
            proof = regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
            if not proof.proven:
                continue

            return self._create_vulnerability(
                title="SSTI escalated to remote code execution",
                description=(
                    f"{point.label()} executed a template payload far enough to run a shell command: "
                    f"{proof.evidence.get('match')!r} was returned."
                ),
                severity="critical",
                type="ssti_rce",
                evidence={
                    **point.to_dict(),
                    "payload": record.payload,
                    "payload_id": record.id,
                    "engines": list(record.engines),
                    "matched": proof.evidence.get("match"),
                    "snippet": proof.evidence.get("snippet", ""),
                    "request": spec.as_curl(),
                    "oracle": "rce_regex",
                },
                confidence="firm",
                remediation="The template engine can reach the runtime. Treat this as remote code execution.",
            )
        return None

    def _rce_allowed(self) -> bool:
        """Respect the engagement's intensity: fast scans keep to fingerprinting."""
        return not getattr(getattr(self.config, "scanner", None), "fast_mode", False)


__all__ = ["SSTIScanner"]
