"""
XSS engine — sink-aware reflection proof instead of substring matching.

The old check was ``payload in body``. That reports a finding when the vector is
HTML-escaped, when it is reflected inside a JS string it cannot break out of, and
when it merely sits in static page text. This engine:

  * captures a baseline and ignores vectors already present there,
  * classifies the sink the reflection landed in (HTML, attribute, script, comment,
    style, title, textarea) and only proves vectors that are safe for that sink,
  * requires the dangerous characters to still be literal (a quote that came back
    as ``&quot;`` is not an attribute breakout),
  * feeds a per-context payload list from ``data/payloads/xss.json``,
  * runs the static sink analysis (DOM sources/sinks, clobbering) as separate,
    clearly labelled *pattern* findings rather than as XSS proof.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Budget, Response, capture, reflection_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)


def _budget_seconds(config: object) -> float:
    """Per-module wall-clock budget from config (scanner.module_budget_seconds)."""
    return float(getattr(getattr(config, "scanner", None), "module_budget_seconds", 45.0))


MAX_POINTS = 8
MAX_PAYLOADS_PER_CONTEXT = 6

# Parameter-name families and the payload contexts each warrants.
CONTEXT_ORDER = (
    "attribute_double_quote",
    "attribute_single_quote",
    "javascript_single_quote",
    "javascript_double_quote",
    "html",
    "url",
)

_DOM_SINKS = (
    (r"document\.write(?:ln)?\s*\(", "document.write"),
    (r"\.innerHTML\s*=", "innerHTML assignment"),
    (r"\.outerHTML\s*=", "outerHTML assignment"),
    (r"\.insertAdjacentHTML\s*\(", "insertAdjacentHTML"),
    (r"document\.createRange\(\)\.createContextualFragment", "createContextualFragment"),
    (r"\.srcdoc\s*=", "iframe srcdoc"),
    (r"eval\s*\(", "eval"),
    (r"new\s+Function\s*\(", "Function constructor"),
    (r"setTimeout\s*\(\s*[\"'`]", "setTimeout with a string"),
    (r"\$\([^)]*\)\.html\s*\(", "jQuery .html()"),
    (r"\.append\s*\(\s*[^)]*location", "jQuery .append(location)"),
)

_DOM_SOURCES = (
    "location.hash",
    "location.search",
    "location.href",
    "location.pathname",
    "document.URL",
    "document.documentURI",
    "document.referrer",
    "window.name",
    "document.cookie",
    "postMessage",
)

_IMMEDIATE_PATTERNS = (
    r"onerror\s*=\s*[\"']?alert",
    r"onload\s*=\s*[\"']?alert",
    r"ontoggle\s*=\s*[\"']?alert",
    r"onanimationend\s*=\s*[\"']?alert",
    r"onfocus\s*=\s*[\"']?alert",
    r"<svg[^>]*onload",
    r"<img[^>]*onerror",
    r"<script[^>]*>[^<]*alert",
)


class XSSScanner(BaseScanner):
    """Context-aware reflected XSS engine with DOM pattern analysis."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "XSSScanner"
        self.description = "Reflected XSS with sink classification, plus DOM source/sink and clobbering analysis"
        self.version = "4.0.0"
        self.capabilities = [
            "Context-aware reflected XSS",
            "Sink classification (HTML/attribute/script/URL)",
            "Escaping detection",
            "DOM source/sink pattern analysis",
            "DOM clobbering detection",
            "Template injection markers",
            "WAF evasion",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Test reflection sinks across discovered inputs, then analyse client-side sinks."""
        logger.info("XSS scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 5, "Mapping reflection surface")
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=False,
            )
            points = prioritise(surface.points, wanted_hints=("html", "url"))[:MAX_POINTS]

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            budget = Budget(_budget_seconds(self.config))
            if points:
                for index, point in enumerate(points):
                    if budget.exhausted:
                        logger.info("XSS budget spent after %ss", round(budget.elapsed))
                        break
                    self._update_progress(
                        progress_callback, 10 + int(index / len(points) * 60), f"Testing {point.label()}"
                    )
                    vulnerabilities.extend(await self._probe_point(point, baseline))

            self._update_progress(progress_callback, 75, "Analysing DOM sinks")
            vulnerabilities.extend(self._analyse_dom(baseline.body, url))

            self._update_progress(progress_callback, 100, "completed")
            proven = [v for v in vulnerabilities if v.confidence == "firm"]
            status = "Vulnerable" if proven else "Clean"
            details = (
                f"Proven XSS: {len(proven)}. Pattern observations: {len(vulnerabilities) - len(proven)}. "
                f"Inputs tested: {len(points)}."
            )
            return self._format_result(status, details, vulnerabilities, surface.to_dict())

        except Exception as exc:  # noqa: BLE001
            logger.exception("XSS scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Reflection probing ───────────────────────────────────────────
    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        tried: set[str] = set()

        for context in CONTEXT_ORDER:
            records = payloads_for("xss", context=context, limit=MAX_PAYLOADS_PER_CONTEXT)
            for record in records:
                if record.id in tried:
                    continue
                tried.add(record.id)

                spec = point.with_payload(record.payload)
                response = await capture(self.http_client, spec.method, spec.url, **spec.kwargs())
                if not response.ok:
                    continue

                proof = reflection_proof(response.body, record.payload, baseline=baseline, context=context)
                if not proof.proven:
                    continue

                stored = self._looks_stored(response, baseline, record.payload)
                findings.append(
                    self._create_vulnerability(
                        title=f"{'Stored' if stored else 'Reflected'} XSS in {point.label()}",
                        description=(
                            f"The vector reached the response unescaped inside {proof.evidence.get('context')}. "
                            "A raw echo is not enough for this verdict: the sink context was classified and the "
                            "vector still held the characters that break out of it."
                        ),
                        severity="high",
                        type="xss_stored" if stored else "xss_reflected",
                        evidence={
                            **point.to_dict(),
                            "payload": record.payload,
                            "payload_id": record.id,
                            "sink_context": proof.evidence.get("context"),
                            "confidence_score": proof.confidence,
                            "snippet": proof.evidence.get("snippet", ""),
                            "request": spec.as_curl(),
                            "oracle": "reflection_context",
                        },
                        confidence="firm",
                        remediation=(
                            "Context-encode output per sink (HTML body, attribute, JS string, URL). A CSP "
                            "with no 'unsafe-inline' and a nonce is defence in depth, not a substitute."
                        ),
                    )
                )
                break  # one proven payload per context is enough for this input

            if len(findings) >= 2:
                break

        return findings

    @staticmethod
    def _looks_stored(response: Response, baseline: Response, payload: str) -> bool:
        """Heuristic: the payload appears without the request echo, so it may be persisted."""
        if response.body.count(payload) <= 1:
            return False
        return payload not in baseline.body

    # ── DOM pattern analysis ─────────────────────────────────────────
    def _analyse_dom(self, body: str, url: str) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        if not body:
            return findings

        # 1. Tainted source feeding a dangerous sink in the same script block.
        for script in re.findall(r"<script[^>]*>(.*?)</script>", body, re.I | re.S):
            for sink_pattern, sink_label in _DOM_SINKS:
                if not re.search(sink_pattern, script):
                    continue
                source = next((src for src in _DOM_SOURCES if src in script), None)
                if source is None:
                    continue
                snippet = self._snippet_for(script, sink_pattern)
                findings.append(
                    self._create_vulnerability(
                        title=f"DOM XSS sink fed by a tainted source ({sink_label})",
                        description=f"{source} reaches {sink_label} in inline JavaScript.",
                        severity="medium",
                        type="dom_xss",
                        evidence={"url": url, "source": source, "sink": sink_label, "code": snippet},
                        confidence="tentative",
                        remediation="Sanitise the value (DOMPurify) or use textContent instead of HTML sinks.",
                    )
                )
                break  # one sink finding per script block

        # 2. Framework unescaped-render markers.
        framework_markers = {
            "dangerouslySetInnerHTML": "React",
            "[innerHTML]": "Angular",
            "bypassSecurityTrustHtml": "Angular",
            "v-html": "Vue",
            "| safe": "Django/Jinja2",
            "innerHTML": "vanilla DOM",
        }
        detected = [label for marker, label in framework_markers.items() if marker in body]
        if detected:
            findings.append(
                self._create_vulnerability(
                    title=f"Unescaped HTML rendering in use ({', '.join(sorted(set(detected)))})",
                    description="The page contains framework-specific raw-HTML bindings; those call sites are "
                    "where DOM XSS lives if input reaches them.",
                    severity="low",
                    type="code_pattern",
                    evidence={"url": url, "markers": sorted(set(detected))},
                    confidence="tentative",
                    remediation="Audit every raw-HTML binding; sanitise or trust only server-side constants.",
                )
            )

        # 3. DOM clobbering: elements named after globals the page reads.
        clobber_re = re.compile(
            r"""<(?:a|form|img|embed|object)\b[^>]*\b(?:id|name)\s*=\s*["'](location|document|window|self|top|origin)["']""",
            re.I,
        )
        clobber = clobber_re.search(body)
        if clobber:
            findings.append(
                self._create_vulnerability(
                    title="DOM clobbering candidate",
                    description=f"An element named '{clobber.group(1)}' shadows a global the page may read.",
                    severity="low",
                    type="dom_xss",
                    evidence={"url": url, "snippet": clobber.group(0)[:160]},
                    confidence="tentative",
                    remediation="Avoid global DOM property names as id/name, or use document.currentScript.",
                )
            )

        return findings

    @staticmethod
    def _snippet_for(script: str, pattern: str) -> str:
        match = re.search(pattern, script)
        if not match:
            return ""
        start = max(0, match.start() - 60)
        return re.sub(r"\s+", " ", script[start : match.end() + 60]).strip()


__all__ = ["XSSScanner"]
