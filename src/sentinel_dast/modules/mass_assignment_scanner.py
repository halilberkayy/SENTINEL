"""
Mass assignment engine.

A framework that binds request bodies to models will accept fields the form never
shows. The proof is behavioural, not textual: add an extra field with an
observable effect (a role, a flag, a price) and check whether the response
reflects it. Sending ``isAdmin=true`` and seeing ``"isAdmin": true`` come back is
the whole test; the engine just has to know which keys are worth trying and how
to recognise that the server echoed them as data rather than text.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Response, capture, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 12


class MassAssignmentScanner(BaseScanner):
    """Body-binding probe for fields the UI never sends."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "MassAssignmentScanner"
        self.description = "Mass assignment detector: hidden fields bound from the request body"
        self.version = "1.0.0"
        self.capabilities = [
            "Privilege fields (role, isAdmin, verified)",
            "Price/quantity fields",
            "Ownership fields (ownerId, userId)",
            "JSON and form bodies",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Add hidden fields to each writable body and look for the echo."""
        logger.info("Mass assignment scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=False,
            )
            writable = [p for p in surface.points if p.method.upper() in ("POST", "PUT", "PATCH")]
            writable = prioritise(writable)[:MAX_POINTS]
            if not writable:
                return self._format_result("Clean", "No writable bodies discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            for index, point in enumerate(writable):
                self._update_progress(
                    progress_callback, 10 + int(index / len(writable) * 85), f"Testing {point.label()}"
                )
                finding = await self._probe_point(point, baseline)
                if finding:
                    findings.append(finding)

            self._update_progress(progress_callback, 100, "completed")
            # One finding per route: the first extra field a route accepts is the proof.
            unique: list[Vulnerability] = []
            seen_routes: set[str] = set()
            for finding in findings:
                route = f"{finding.evidence.get('url')}|{finding.evidence.get('method')}"
                if route in seen_routes:
                    continue
                seen_routes.add(route)
                unique.append(finding)
            status = "Vulnerable" if unique else "Clean"
            return self._format_result(
                status,
                f"Tested {len(writable)} writable bodies; {len(unique)} accept extra fields.",
                unique,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Mass assignment scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> Vulnerability | None:
        for record in payloads_for("mass_assignment", limit=8):
            try:
                field, value = record.payload.split("=", 1)
            except ValueError:
                continue
            value = _coerce(value)

            if point.location == "json":
                body = dict(point.json_body or {})
                body[field] = value
                response = await capture(
                    self.http_client,
                    point.method,
                    point.url,
                    data=json.dumps(body),
                    headers={**point.headers, "Content-Type": "application/json"},
                )
            elif point.location in ("form", "multipart"):
                body = dict(point.form)
                body[field] = str(value)
                response = await capture(self.http_client, point.method, point.url, data=body)
            else:
                continue

            if not response.ok:
                continue

            # The field must come back with the value we sent, as data.
            pattern = rf'"{field}"\s*:\s*{_json_literal(value)}'
            proof = regex_proof(response.body, pattern, baseline=baseline)
            if not proof.proven:
                continue

            return self._create_vulnerability(
                title=f"Mass assignment: '{field}' accepted from the client",
                description=(
                    f"{point.label()} binds a field the UI never sends: setting {field}={value!r} is echoed "
                    "back, so the server accepted it into the model."
                ),
                severity=record.severity,
                type="mass_assignment",
                evidence={
                    **point.to_dict(),
                    "field": field,
                    "sent_value": value,
                    "matched": proof.evidence.get("match"),
                    "payload_id": record.id,
                    "oracle": "field_echo",
                },
                confidence="firm",
                remediation=(
                    "Bind request bodies to explicit DTOs with an allowlist of writable fields. Never bind "
                    "directly to the persistence model."
                ),
            )
        return None


def _coerce(value: str) -> Any:
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered.isdigit():
        return int(lowered)
    return value


def _json_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    return rf'"{value}"'


__all__ = ["MassAssignmentScanner"]
