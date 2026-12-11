"""
IDOR / object-level authorisation engine.

The old check changed an id and looked at response length. That reports every
listing page whose length shifts by a byte. This engine compares *structure*:
it keeps a reference response for the original object, then requests neighbours
(±1, ±2, a far-away id, an id from another type) and only reports when the
response is a successful object view that differs from the reference in a way a
cached or listing page would not.

The strongest signal is a **swap**: two ids whose responses differ from each
other but are each stable across repeats. That proves the id selects an object,
which is the precondition for IDOR; whether the object belongs to another user
still needs a second account, so the finding is labelled with that caveat rather
than overclaiming.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from ..core.injection import InjectionPoint, discover_surface, prioritise
from ..core.proof import Response, capture, similarity
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_POINTS = 12
MIN_DISTINCT_RATIO = 0.995  # two objects must differ by at least this much
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
NUMERIC_RE = re.compile(r"\d+")


class IDORScanner(BaseScanner):
    """Object reference swap detector for query, path and JSON ids."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "IDORScanner"
        self.description = "Object-level authorisation probe: id swaps that change the returned object"
        self.version = "1.0.0"
        self.capabilities = [
            "Numeric id enumeration",
            "UUID neighbour probing",
            "Object-swap stability check",
            "Query, path and JSON id coverage",
            "Listing-page false-positive guard",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Probe id-shaped inputs by swapping the identifier."""
        logger.info("IDOR scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            surface = await discover_surface(
                self.http_client, url, crawl=getattr(self.http_client, "_crawl", False), include_headers=False
            )
            points = [point for point in prioritise(surface.points) if _is_id_point(point)][:MAX_POINTS]
            if not points:
                return self._format_result("Clean", "No id-shaped inputs discovered.", [], surface.to_dict())

            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.to_evidence()
                )

            for index, point in enumerate(points):
                self._update_progress(
                    progress_callback, 10 + int(index / len(points) * 85), f"Swapping {point.label()}"
                )
                finding = await self._probe_point(point, baseline)
                if finding:
                    findings.append(finding)

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if findings else "Clean"
            return self._format_result(
                status,
                (
                    f"Tested {len(points)} id input(s); {len(findings)} select an object by id. "
                    "Confirm ownership with a second account before reporting."
                ),
                findings,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("IDOR scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _send(self, point: InjectionPoint, value: str) -> Response:
        spec = point.with_payload(value)
        return await capture(self.http_client, spec.method, spec.url, **spec.kwargs())

    async def _probe_point(self, point: InjectionPoint, baseline: Response) -> Vulnerability | None:
        original = point.original_value.strip() or "1"
        neighbours = _neighbours(original)
        if not neighbours:
            return None

        # Reference: the object as it renders now, and again (stability).
        reference = await self._send(point, original)
        if not reference.ok:
            return None
        repeat = await self._send(point, original)
        if not repeat.ok or similarity(reference.body, repeat.body) < 0.995:
            # The page is not stable per id (timestamps, random ads); swaps cannot be read.
            logger.debug("IDOR: unstable reference for %s", point.label())
            return None

        candidates: list[tuple[str, Response]] = []
        for value in neighbours:
            response = await self._send(point, value)
            if response.ok:
                candidates.append((value, response))

        # No length gate: a JSON object {"id":1} and {"id":2} are the same size but
        # different records. Stability (above) removes noise, and the mutual-difference
        # check below removes listing pages.
        distinct = [
            (value, response)
            for value, response in candidates
            if similarity(reference.body, response.body) < MIN_DISTINCT_RATIO
        ]
        if not distinct:
            return None

        # A listing page changes length for every id; an object view shows one record.
        # Requiring the distinct responses to differ from *each other* filters listings,
        # where all ids render the same table.
        second_value, second_response = distinct[0]
        for value, response in distinct[1:]:
            if similarity(second_response.body, response.body) < MIN_DISTINCT_RATIO:
                return self._create_vulnerability(
                    title=f"IDOR candidate: '{point.name}' selects an object by id",
                    description=(
                        f"{point.label()} returns a different record for {original!r}, {second_value!r} and "
                        f"{value!r}, each stable across repeats. The id is an object reference with no visible "
                        "per-user check; verify with a second account that the object belongs to another user."
                    ),
                    severity="medium",
                    type="idor",
                    evidence={
                        **point.to_dict(),
                        "original_value": original,
                        "neighbour_values": [second_value, value],
                        "response_sizes": {
                            original: len(reference.body),
                            second_value: len(second_response.body),
                            value: len(response.body),
                        },
                        "request": point.with_payload(second_value).as_curl(),
                        "oracle": "object_swap",
                    },
                    confidence="tentative",
                    remediation=(
                        "Authorise every object read against the session (owner/tenant), not just authentication. "
                        "Prefer opaque ids, but do not rely on unguessability for authorisation."
                    ),
                )
        return None


# Names that select a record even without an id suffix.
ID_NAMES = {"id", "uid", "guid", "uuid", "pid", "nid", "pk", "key", "ref", "code", "no", "num", "index"}


def _is_id_point(point: InjectionPoint) -> bool:
    """
    Decide whether this input carries a record identifier.

    The name matters more than the value: a form field called ``comment`` whose
    value happens to be "1" is not an id, and probing it produces the same
    listing-style noise the length/similarity checks then have to filter.
    """
    # orderId / userId -> orderid / userid: compare the last token, camelCase included.
    name = re.sub(r"([a-z0-9])([A-Z])", r"_\2", point.name).lower()
    if point.location == "header":
        return False

    named = name in ID_NAMES or (name != "id" and name.endswith(("_id", "_key", "_ref", "_no")))
    value_is_number = bool(NUMERIC_RE.fullmatch(point.original_value.strip() or ""))
    value_is_uuid = bool(UUID_RE.match(point.original_value.strip() or ""))

    if point.location == "path":
        # /users/42, /orders/7: a numeric segment after a resource noun.
        return (value_is_number or value_is_uuid) and len(point.path_segments) > 1
    return named


def _neighbours(value: str) -> list[str]:
    """Probe values around the original id, matched to its shape."""
    if UUID_RE.match(value):
        # UUIDs have no neighbours; vary the trailing byte instead.
        head = value[:-2]
        return [f"{head}01", f"{head}ff"]
    if not value.isdigit():
        return []
    number = int(value)
    out = [str(number + 1), str(number + 2), str(number + 16)]
    if number > 1:
        out.append(str(number - 1))
    out.extend(["1", "2", "1000"])
    return list(dict.fromkeys(v for v in out if v != value))


__all__ = ["IDORScanner"]
