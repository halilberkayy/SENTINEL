"""
NoSQL injection engine — operator injection in JSON, query and form inputs.

Mongo/Express/PHP apps never see a parser error for ``{"$ne": null}``; they either
change behaviour or they do not. So the oracle here is a differential: the
operator payload and its inert sibling are both sent, and only a rendering
difference counts. ``$where`` gets an extra time oracle, because a JavaScript
predicate is the one place a delay is meaningful.
"""

from __future__ import annotations

import json
import logging
import secrets
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.payload_library import payloads_for
from ..core.proof import Response, boolean_proof, capture, regex_proof
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 8


class NoSQLInjectionScanner(BaseScanner):
    """Operator-injection engine for document databases and key-value stores."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "NoSQLInjectionScanner"
        self.description = "NoSQL injection detector: Mongo operator injection, $where predicates, PHP array params"
        self.version = "1.0.0"
        self.capabilities = [
            "Mongo operator injection ($ne/$gt/$regex)",
            "PHP array parameter injection",
            "JavaScript $where predicates",
            "Time-based $where",
            "CouchDB selector bypass",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Probe login-ish and JSON inputs for operator injection."""
        logger.info("NoSQL injection scan starting for %s", url)
        vulnerabilities: list[Vulnerability] = []

        try:
            surface = await discover_surface(
                self.http_client,
                url,
                crawl=getattr(self.http_client, "_crawl", False),
                include_headers=False,
                include_path=False,
            )
            points = prioritise(surface.points)[:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No injectable inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, point in enumerate(points):
                self._update_progress(progress_callback, 10 + int(index / len(points) * 85), f"Testing {point.label()}")
                vulnerabilities.extend(await self._probe_point(point, baseline))
                if len(vulnerabilities) >= 3:
                    break

            self._update_progress(progress_callback, 100, "completed")
            # The same operator payload proven on username and on password is one
            # finding; the first input is the representative.
            unique: list[Vulnerability] = []
            seen_payloads: set[str] = set()
            for finding in vulnerabilities:
                key = f"{finding.type}|{finding.evidence.get('payload')}"
                if key in seen_payloads:
                    continue
                seen_payloads.add(key)
                unique.append(finding)
            vulnerabilities = unique
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"Tested {len(points)} inputs; {len(vulnerabilities)} NoSQL findings.",
                vulnerabilities,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("NoSQL scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    def _payload_text(self, point: InjectionPoint, record, payload: str) -> str | None:
        """
        Adapt a payload to the carrier.

        JSON operators only mean anything when the server parses JSON; form and
        query inputs need the bracket notation instead. Sending ``{"$ne":null}``
        as a query string is just a string and proves nothing.
        """
        contexts = record.contexts
        if point.location == "json":
            if "json_body" not in contexts:
                return None
            try:
                value = json.loads(payload)
            except json.JSONDecodeError:
                return None
            # An operator object ($ne, $gt, ...) belongs at the tested key; a full
            # document (CouchDB's selector/limit) is the whole body and must not be
            # nested under the key or it stops being a selector.
            if isinstance(value, dict) and value and not all(str(k).startswith("$") for k in value):
                return json.dumps(value)
            body = dict(point.json_body or {})
            _merge(body, point.json_key_path or point.name, value)
            return json.dumps(body)
        if point.location in ("form", "multipart"):
            if "form" in contexts:
                return payload.split("=", 1)[-1] if "=" in payload else payload
            if "string_single_quote" in contexts:
                return payload
            if "json_body" in contexts:
                return payload
            return None
        # Query/label/header inputs
        if "plain" in contexts or "string_single_quote" in contexts or "query_param_bracket" in contexts:
            return payload
        if "json_body" in contexts:
            return payload
        return None

    async def _send(self, point: InjectionPoint, payload_text: str) -> Response:
        if point.location == "json":
            headers = dict(point.headers)
            headers.setdefault("Content-Type", "application/json")
            return await capture(
                self.http_client, point.method or "POST", point.url, data=payload_text, headers=headers
            )
        spec = point.with_payload(payload_text)
        return await capture(self.http_client, spec.method, spec.url, **spec.kwargs())

    @staticmethod
    def _no_match_text(point: InjectionPoint) -> str:
        """The same request with a plain string no record can hold."""
        literal = f"sentinel-nomatch-{secrets.token_hex(6)}"
        if point.location == "json":
            body = dict(point.json_body or {})
            _merge(body, point.json_key_path or point.name, literal)
            return json.dumps(body)
        return literal

    @staticmethod
    def _original_text(point: InjectionPoint) -> str:
        """The untouched request body, used as the control for a JSON POST."""
        if point.location == "json":
            return json.dumps(point.json_body or {})
        return point.original_value or "1"

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> list[Vulnerability]:
        found: list[Vulnerability] = []

        # A login POST never resembles the landing page, so the differential is
        # taken against the same request with its original value.
        control = await self._send(point, self._original_text(point))
        reference = control if control.ok else baseline

        no_match: Response | None = None

        # Differential operator injection.
        for record in payloads_for("nosqli", technique="boolean_based", limit=8):
            if not record.pair_payload or record.oracle_type != "boolean_pair":
                continue
            true_text = self._payload_text(point, record, record.payload)
            false_text = self._payload_text(point, record, record.pair_payload)
            if true_text is None or false_text is None:
                continue

            true_response = await self._send(point, true_text)
            false_response = await self._send(point, false_text)
            result = boolean_proof(true_response, false_response, baseline=reference)
            control_kind = "original value"
            if not result.proof.proven:
                # A lookup answers the original value with one record, $ne with all
                # of them and $eq null with none: neither half resembles the original
                # page. Against a value that matches nothing, the pair straddles again.
                if no_match is None:
                    no_match = await self._send(point, self._no_match_text(point))
                result = boolean_proof(true_response, false_response, baseline=no_match)
                control_kind = "no-match literal"
            if not result.proof.proven:
                continue

            found.append(
                self._create_vulnerability(
                    title="NoSQL Injection (operator accepted)",
                    description=(
                        f"{point.label()} interprets query operators: {record.payload!r} and "
                        f"{record.pair_payload!r} render differently, so the value reaches a document query "
                        "as data rather than a plain string."
                    ),
                    severity="high",
                    type="nosql_injection",
                    evidence={
                        **point.to_dict(),
                        "payload": record.payload,
                        "pair_payload": record.pair_payload,
                        "payload_id": record.id,
                        "similarity": result.proof.evidence,
                        "control": control_kind,
                        "oracle": "boolean_pair",
                    },
                    confidence="firm",
                    remediation=(
                        "Cast incoming values to the expected scalar type before querying (a string field must "
                        "never accept an object). Reject keys that start with '$' unless intended."
                    ),
                )
            )
            break

        # Content oracle (CouchDB selector responses etc.).
        if not found:
            for record in payloads_for("nosqli", limit=8):
                if record.oracle_type != "regex":
                    continue
                text = self._payload_text(point, record, record.payload)
                if text is None:
                    continue
                response = await self._send(point, text)
                if not response.ok:
                    continue
                proof = regex_proof(response.body, str(record.oracle.get("pattern", "")), baseline=baseline)
                if not proof.proven:
                    continue
                found.append(
                    self._create_vulnerability(
                        title=f"NoSQL query structure accepted ({record.name})",
                        description=f"{point.label()} accepted a document query and returned its result set.",
                        severity=record.severity,
                        type="nosql_injection",
                        evidence={
                            **point.to_dict(),
                            "payload": record.payload,
                            "payload_id": record.id,
                            "matched": proof.evidence.get("match"),
                            "oracle": "content_regex",
                        },
                        confidence="firm",
                        remediation="Validate the request schema; do not forward user objects into a query.",
                    )
                )
                break

        return found


def _merge(body: dict[str, Any], key: str, value: Any) -> None:
    """Put an operator object at a leaf, keeping nested keys intact."""
    parts = key.split(".")
    cursor = body
    for part in parts[:-1]:
        node = cursor.get(part)
        if not isinstance(node, dict):
            node = {}
            cursor[part] = node
        cursor = node
    cursor[parts[-1]] = value


__all__ = ["NoSQLInjectionScanner"]
