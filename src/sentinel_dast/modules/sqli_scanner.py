"""
SQL Injection engine — evidence-first, dialect-aware, multi-surface.

What changed from the old module, and why:

  * Boolean pairs. The true variant must render like the untouched page *and* the
    false variant must render differently. Both halves have to hold, so a page
    whose rows happen to change between requests no longer reports as blind SQLi.
  * Time checks compare against a control request and repeat. A single slow
    response is not proof; a reproducible delay over the control is.
  * UNION discovery. A NULL ladder finds the column count, then a marker is placed
    in that column. The marker proves execution because it cannot be a reflection.
  * Multi-surface. Query, form, JSON, header, cookie and path inputs all go through
    ``injection.InjectionPoint`` instead of the query string only.
  * Payloads come from ``data/payloads/sqli.json`` with a per-vector oracle, so
    adding a WAF bypass needs no code change.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from ..core.db_errors import find_db_error, has_column_error
from ..core.injection import InjectionPoint, RequestSpec, discover_surface, prioritise
from ..core.payload_library import PayloadRecord, payloads_for
from ..core.proof import (
    Budget,
    Response,
    boolean_proof,
    capture,
    marker_proof,
    time_proof,
)
from ..core.tamper_engine import TamperEngine
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)


def _budget_seconds(config: object) -> float:
    """Per-module wall-clock budget from config (scanner.module_budget_seconds)."""
    return float(getattr(getattr(config, "scanner", None), "module_budget_seconds", 45.0))


MAX_POINTS = 10
MAX_UNION_COLUMNS = 8
MARKER = "sentrnl"
# A control payload for timing: same syntax, no delay function.
TIME_CONTROL_PAYLOAD = "' AND 1=1-- -"


class SQLIScanner(BaseScanner):
    """Proof-driven SQL injection assessment across every injection surface."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "SQLIScanner"
        self.description = "Evidence-backed SQL injection engine: error, boolean, time and UNION oracles"
        self.version = "4.0.0"
        self.capabilities = [
            "Error-based SQLi",
            "Boolean differential SQLi",
            "Time-based blind SQLi (control-normalised)",
            "UNION column discovery",
            "DBMS fingerprinting",
            "Query / form / JSON / header / cookie / path coverage",
            "WAF evasion",
        ]
        self.tamper_engine = TamperEngine()

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Probe every injection surface on the target with proof oracles."""
        logger.info("SQLi scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            self._update_progress(progress_callback, 5, "Mapping injection surface")
            surface = await discover_surface(
                self.http_client, url, crawl=getattr(self.http_client, "_crawl", False), include_headers=True
            )
            points = prioritise(surface.points, wanted_hints=("sql",))[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No injectable inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable",
                    f"Baseline returned HTTP {baseline.status or 'error'}; findings would describe a protection page.",
                    [],
                    baseline.to_evidence(),
                )

            dbms: str | None = None
            tested = 0
            budget = Budget(_budget_seconds(self.config))
            for point in points:
                if budget.exhausted:
                    logger.info(
                        "SQLi budget spent after %ss; %d inputs untested", round(budget.elapsed), len(points) - tested
                    )
                    break
                tested += 1
                self._update_progress(progress_callback, 5 + int(tested / len(points) * 90), f"Testing {point.label()}")
                found, point_dbms = await self._probe_point(url, point, baseline)
                vulnerabilities.extend(found)
                dbms = dbms or point_dbms
                if len(vulnerabilities) >= 6:
                    break

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            detail = f"Tested {tested} of {len(points)} inputs ({surface.to_dict()['total']} discovered)."
            if dbms:
                detail += f" Backend fingerprint: {dbms}."
            return self._format_result(status, detail, vulnerabilities, surface.to_dict())

        except Exception as exc:  # noqa: BLE001 - a module crash must not kill the scan
            logger.exception("SQLi scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Per-point probing ────────────────────────────────────────────
    async def _probe_point(
        self, root_url: str, point: InjectionPoint, baseline: Response
    ) -> tuple[list[Vulnerability], str | None]:
        found: list[Vulnerability] = []
        dbms: str | None = None

        error_hit, point_dbms = await self._error_probe(point, baseline)
        if error_hit is not None:
            found.append(error_hit)
            dbms = point_dbms
            # A confirmed error finding already proves injection; keep going for impact.

        union_hit, union_dbms = await self._union_probe(point, baseline)
        if union_hit is not None:
            found.append(union_hit)
            dbms = dbms or union_dbms

        bool_hit = await self._boolean_probe(point, baseline)
        if bool_hit is not None:
            found.append(bool_hit)

        if not found:
            time_hit, time_dbms = await self._time_probe(point)
            if time_hit is not None:
                found.append(time_hit)
                dbms = dbms or time_dbms

        return found, dbms

    async def _send(self, point: InjectionPoint, payload: str, method: str | None = None) -> Response:
        spec: RequestSpec = point.with_payload(payload, method=method)
        return await capture(self.http_client, spec.method, spec.url, **spec.kwargs())

    def _variant(self, record: PayloadRecord) -> list[str]:
        """Payload plus tampered variants when WAF bypass is enabled."""
        if not getattr(self.config.scanner, "enable_waf_bypass", False):
            return [record.payload]
        variants = [record.payload]
        variants.extend(self.tamper_engine.tamper(record.payload, level="standard")[1:3])
        return list(dict.fromkeys(variants))

    # ── Error oracle ─────────────────────────────────────────────────
    async def _error_probe(self, point: InjectionPoint, baseline: Response) -> tuple[Vulnerability | None, str | None]:
        for record in payloads_for("sqli", technique="error_based", contexts=self._contexts(point), limit=8):
            for payload in self._variant(record):
                response = await self._send(point, payload)
                # Error-based findings arrive as a 500; only a transport failure disqualifies.
                if response.status == 0 or not response.body:
                    continue
                hit = find_db_error(response.body, baseline_body=baseline.body)
                if hit is None:
                    continue
                return (
                    self._create_vulnerability(
                        title=f"Error-based SQL Injection ({hit.dbms.upper()})",
                        description=(
                            f"A database parser error appeared in {point.label()} that is absent from the "
                            f"clean response. The engine leaked: {hit.match!r}"
                        ),
                        severity="high",
                        type="sql_injection",
                        evidence={
                            **point.to_dict(),
                            "payload": payload,
                            "payload_id": record.id,
                            "dbms": hit.dbms,
                            "db_error": hit.match,
                            "response_snippet": response.snippet(around=hit.match),
                            "request": point.with_payload(payload).as_curl(),
                            "oracle": "error_based",
                        },
                        confidence="firm",
                        remediation=(
                            "Use parameterised queries for every statement. If the ORM already does, check "
                            "raw fragments, ORDER BY/LIMIT interpolation and LIKE clauses."
                        ),
                    ),
                    hit.dbms,
                )
        return None, None

    # ── Boolean oracle ───────────────────────────────────────────────
    async def _boolean_probe(self, point: InjectionPoint, baseline: Response) -> Vulnerability | None:
        for record in payloads_for("sqli", technique="boolean_based", contexts=self._contexts(point), limit=6):
            if not record.pair_payload:
                continue
            true_response = await self._send(point, record.payload)
            if not true_response.ok:
                continue
            false_response = await self._send(point, record.pair_payload)
            if not false_response.ok:
                continue

            result = boolean_proof(true_response, false_response, baseline=baseline)
            if not result.proof.proven:
                continue

            return self._create_vulnerability(
                title="Boolean-based Blind SQL Injection",
                description=(
                    f"{point.label()} changes the rendered page when a condition is true versus false. "
                    f"The TRUE payload kept the page identical to the baseline while the FALSE payload "
                    f"diverged, which only a parsed statement can cause."
                ),
                severity="high",
                type="sqli_blind",
                evidence={
                    **point.to_dict(),
                    "payload": record.payload,
                    "false_payload": record.pair_payload,
                    "payload_id": record.id,
                    "similarity": result.proof.evidence,
                    "true_snippet": true_response.snippet(),
                    "false_snippet": false_response.snippet(),
                    "request": point.with_payload(record.payload).as_curl(),
                    "oracle": "boolean_pair",
                },
                confidence="firm",
                remediation="Parameterise the query and confirm the sink for this input.",
            )
        return None

    # ── Time oracle ──────────────────────────────────────────────────
    async def _time_probe(self, point: InjectionPoint) -> tuple[Vulnerability | None, str | None]:
        for record in payloads_for("sqli", technique="time_based", contexts=self._contexts(point), limit=4):
            expected = float(record.oracle.get("seconds", 5))

            # Attack twice, control once. The control keeps the syntax but drops the delay.
            async def attack(payload: str = record.payload) -> Response:
                return await self._send(point, payload)

            async def control() -> Response:
                return await self._send(point, TIME_CONTROL_PAYLOAD)

            before = await attack()
            if not before.ok:
                continue
            result = await time_proof(attack, control, expected_delay=expected, repeats=2)
            if not result.proof.proven:
                continue

            dbms = record.dbms[0] if record.dbms else None
            return (
                self._create_vulnerability(
                    title="Time-based Blind SQL Injection",
                    description=(
                        f"{point.label()} delayed the response by {result.attack_elapsed:.2f}s versus a "
                        f"{result.control_elapsed:.2f}s control, reproducibly across repeats."
                    ),
                    severity="high",
                    type="sqli_blind",
                    evidence={
                        **point.to_dict(),
                        "payload": record.payload,
                        "payload_id": record.id,
                        "timing": result.proof.evidence,
                        "request": point.with_payload(record.payload).as_curl(),
                        "oracle": "time_delay",
                    },
                    confidence="firm",
                    remediation="Parameterise the query; verify the sink actually builds SQL from this input.",
                ),
                dbms,
            )
        return None, None

    # ── UNION oracle ─────────────────────────────────────────────────
    async def _union_probe(self, point: InjectionPoint, baseline: Response) -> tuple[Vulnerability | None, str | None]:
        probe = payloads_for(
            "sqli", technique="union_based", contexts=self._contexts(point), tags=("column-discovery",), limit=1
        )
        if not probe:
            return None, None

        template = probe[0].payload
        attempts: list[tuple[int, Response, Response]] = []
        columns: int | None = None

        for count in range(1, MAX_UNION_COLUMNS + 1):
            payload = re.sub(r"SELECT\s+NULL(?:,\s*NULL)*", "SELECT " + ",".join(["NULL"] * count), template, count=1)
            response = await self._send(point, payload)
            if not response.ok:
                continue
            attempts.append((count, response, baseline))
            if not has_column_error(response.body, baseline_body=baseline.body):
                columns = count
                break

        if columns is None:
            return None, None

        # Confirm with a marker in the discovered column position.
        marker_payload = "' UNION SELECT " + ",".join([f"'{MARKER}'"] + ["NULL"] * (columns - 1)) + "-- -"
        confirmation = await self._send(point, marker_payload)
        if not confirmation.ok:
            return None, None

        proof = marker_proof(confirmation.body, [MARKER], baseline=baseline, sent_payload=marker_payload)
        if not proof.proven:
            return None, None

        return (
            self._create_vulnerability(
                title="UNION-based SQL Injection",
                description=(
                    f"{point.label()} accepts a {columns}-column UNION and echoed a marker that was not in "
                    f"the clean response, so the injected SELECT executed and its result is rendered."
                ),
                severity="critical",
                type="sql_injection",
                evidence={
                    **point.to_dict(),
                    "columns": columns,
                    "payload": marker_payload,
                    "request": point.with_payload(marker_payload).as_curl(),
                    "response_snippet": proof.evidence.get("snippet", ""),
                    "oracle": "column_count+marker",
                    "column_ladder": [n for n, _, _ in attempts],
                },
                confidence="firm",
                remediation=(
                    "Parameterise the statement. UNION injection usually means full read access to the "
                    "tables the query can reach."
                ),
            ),
            None,
        )

    # ── Helpers ──────────────────────────────────────────────────────
    @staticmethod
    def _context(point: InjectionPoint) -> str:
        """
        Map an injection location to the payload-context vocabulary.

        Quote shape is unknown until a probe fails, so both the numeric and the
        single-quote families are allowed. Sending only one family is what made
        the old module miss numeric sinks on JSON APIs.
        """
        if point.location == "path":
            return "numeric"
        if point.location == "json":
            return "string_double_quote"
        return "string_single_quote"

    @staticmethod
    def _contexts(point: InjectionPoint) -> tuple[str, ...]:
        """All plausible quote shapes for a point, numeric sinks included."""
        family = SQLIScanner._context(point)
        if family == "string_double_quote":
            return ("string_double_quote", "string_single_quote", "numeric")
        if family == "numeric":
            return ("numeric", "string_single_quote")
        return ("string_single_quote", "numeric", "string_double_quote")


__all__ = ["SQLIScanner"]
