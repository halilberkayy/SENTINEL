"""
Two-role object authorisation check (BOLA / IDOR with a second account).

idor_scanner proves that an id selects an object. Whether the object belongs to
someone else needs a second account, and that is what this module does: every
object URL the primary account can open is requested again as the second
account and anonymously.

A finding needs all of:

* the primary account gets a 2xx object view,
* an anonymous request does not get the same content (so the object is not public),
* the second account gets a 2xx response that matches the primary's view.

Before any probe the two identities are compared on the target page: if both see
the same page, they are probably the same account and the result is marked
unreliable instead of reporting every object as shared.

Only GET requests are replayed. The second identity comes from the engine
(``--alt-cookie``, ``--alt-bearer``, ``--alt-header`` or ``--alt-login-field``).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

from ..core.injection import InjectionPoint, discover_surface, points_from_path, points_from_url, prioritise
from ..core.proof import Response, capture, similarity
from .base_scanner import BaseScanner, Vulnerability
from .idor_scanner import _is_id_point

logger = logging.getLogger(__name__)

MAX_OBJECTS = 20
SAME_CONTENT = 0.95  # second account's view counts as the same object at or above this
SAME_ACCOUNT = 0.99  # identical landing pages: the two identities are one account
MIN_BODY = 20
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]{1,2048})["']""", re.I)


def _object_points(url: str) -> list[InjectionPoint]:
    return [p for p in points_from_url(url) + points_from_path(url) if _is_id_point(p)]


def _linked_object_points(html: str, base: str) -> list[InjectionPoint]:
    """Id-carrying links on the primary account's page, query strings included.

    Surface discovery skips links with a query string; object links such as
    /invoice?id=1001 are exactly the ones this check needs.
    """
    host = urlparse(base).hostname
    points: list[InjectionPoint] = []
    for match in _HREF_RE.finditer(html):
        link = urljoin(base, match.group(1))
        if urlparse(link).hostname == host:
            points.extend(_object_points(link))
    return points


def _is_success(response: Response) -> bool:
    return response.error is None and 200 <= response.status < 300


class BOLAScanner(BaseScanner):
    """Replays the primary account's object requests as a second account and anonymously."""

    def __init__(self, config: Any, http_client: Any) -> None:
        super().__init__(config, http_client)
        self.name = "BOLAScanner"
        self.description = "Two-role object authorisation check: can a second account read the first one's objects"
        self.version = "1.0.0"
        self.capabilities = [
            "Second-account replay of object URLs",
            "Anonymous replay to rule out public objects",
            "Same-account guard on the landing page",
            "Query and path id coverage",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        alt = getattr(self.http_client, "alt_identity", None)
        if alt is None:
            return self._format_result(
                "Skipped",
                "Needs a second identity: pass --alt-cookie, --alt-bearer, --alt-header or --alt-login-field.",
                [],
            )

        anonymous = self.http_client.with_identity()
        try:
            return await self._scan(url, alt, anonymous, progress_callback)
        except Exception as exc:  # noqa: BLE001
            logger.exception("BOLA scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])
        finally:
            await anonymous.close()

    async def _scan(self, url: str, alt: Any, anonymous: Any, progress_callback: Callable | None) -> dict[str, Any]:
        if (
            alt.get_auth_headers() == self.http_client.get_auth_headers()
            and alt.get_auth_cookies() == self.http_client.get_auth_cookies()
        ):
            return self._format_result("Unreliable", "The second identity sends the same credentials.", [])

        own_landing = await capture(self.http_client, "GET", url)
        if not _object_points(url):
            # On a non-object page two accounts should see different content
            # (name, own records). The same page means one account twice.
            alt_landing = await capture(alt, "GET", url)
            ratio = similarity(own_landing.body, alt_landing.body)
            if _is_success(own_landing) and _is_success(alt_landing) and ratio >= SAME_ACCOUNT:
                return self._format_result(
                    "Unreliable",
                    "Both identities see the same page at the target URL; they look like the same account.",
                    [],
                    {"landing_similarity": round(ratio, 3)},
                )

        surface = await discover_surface(
            self.http_client, url, crawl=getattr(self.http_client, "_crawl", False), include_headers=False
        )
        points = [p for p in prioritise(surface.points) if p.location in {"query", "path"} and _is_id_point(p)]
        if _is_success(own_landing):
            points.extend(_linked_object_points(own_landing.body, url))
        objects: dict[str, InjectionPoint] = {}
        for point in points:
            spec = point.with_payload(point.original_value)
            objects.setdefault(spec.as_curl(), point)
        candidates = list(objects.values())[:MAX_OBJECTS]
        if not candidates:
            return self._format_result("Clean", "No object URLs with ids found as the primary account.", [])

        findings: list[Vulnerability] = []
        for index, point in enumerate(candidates):
            self._update_progress(
                progress_callback, 10 + int(index / len(candidates) * 85), f"Replaying {point.label()}"
            )
            finding = await self._probe(point, alt, anonymous)
            if finding:
                findings.append(finding)

        self._update_progress(progress_callback, 100, "completed")
        return self._format_result(
            "Vulnerable" if findings else "Clean",
            f"Replayed {len(candidates)} object request(s) as a second account; {len(findings)} readable by it.",
            findings,
            surface.to_dict(),
        )

    async def _probe(self, point: InjectionPoint, alt: Any, anonymous: Any) -> Vulnerability | None:
        spec = point.with_payload(point.original_value)
        kwargs = spec.kwargs()
        own = await capture(self.http_client, spec.method, spec.url, **kwargs)
        if not _is_success(own) or len(own.body.strip()) < MIN_BODY:
            return None

        anon = await capture(anonymous, spec.method, spec.url, **kwargs)
        if _is_success(anon) and similarity(anon.body, own.body) >= SAME_CONTENT:
            return None  # public object

        other = await capture(alt, spec.method, spec.url, **kwargs)
        if not _is_success(other):
            return None
        ratio = similarity(other.body, own.body)
        if ratio < SAME_CONTENT:
            return None

        return Vulnerability(
            title=f"Broken object level authorisation: {point.label()}",
            description=(
                f"The object at {spec.url} ({point.name}={point.original_value!r}) is returned to a second account "
                f"(HTTP {other.status}, {ratio:.0%} identical to the owner's view) while anonymous requests get "
                f"HTTP {anon.status or 'error'}. The server checks that a user is signed in but not that the "
                "object belongs to them."
            ),
            severity="high",
            type="bola",
            cwe_id="CWE-639",
            cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            evidence={
                "url": spec.url,
                "parameter": point.name,
                "location": point.location,
                "value": point.original_value,
                "owner_status": own.status,
                "second_account_status": other.status,
                "anonymous_status": anon.status,
                "similarity": round(ratio, 3),
                "owner_snippet": own.snippet(),
                "second_account_snippet": other.snippet(),
                "request": spec.as_curl(),
            },
            poc_available=True,
            poc_curl=spec.as_curl() + "  # send with the second account's session",
            exploit_difficulty="Easy",
            remediation=(
                "Authorise every object read and write against the signed-in user (ownership or tenancy check in "
                "the data layer, deny by default). Use unguessable ids as defence in depth, not as the control."
            ),
            references=[
                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                "https://cwe.mitre.org/data/definitions/639.html",
            ],
        )
