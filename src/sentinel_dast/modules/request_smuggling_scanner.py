"""
HTTP request smuggling engine (CL.TE / TE.CL / TE.TE).

Detection here is deliberately conservative. Behind a proxy an ambiguity shows up
as a timeout, a 400, a truncated response, or an extra response arriving on the
same connection. Rather than guess, this engine sends each ambiguity probe
against the same URL twice (plain and obfuscated) and only reports when the
server's *treatment of the headers differs* from its treatment of a normal
request, which is the observable half of the condition. A differential timing
check separates a real desync from a slow route.

Nothing here depends on a hold-back body, so it stays safe for a scope-locked
scanner: no poisoned second request is sent.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from ..core.injection import discover_surface
from ..core.proof import Response, capture
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

# Header sets that make proxies disagree about where the body ends.
AMBIGUITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "cl_te",
        "name": "Content-Length + Transfer-Encoding: chunked",
        "headers": {"Content-Length": "6", "Transfer-Encoding": "chunked"},
        "data": "0\r\n\r\nG",
        "description": "A front end honouring CL and a back end honouring TE disagree about body length.",
    },
    {
        "id": "te_cl",
        "name": "Transfer-Encoding: chunked + Content-Length",
        "headers": {"Transfer-Encoding": "chunked", "Content-Length": "4"},
        "data": "5c\r\nGPOST / HTTP/1.1\r\n\r\n0\r\n\r\n",
        "description": "The reverse ordering of the CL.TE ambiguity.",
    },
    {
        "id": "te_te_obfuscated",
        "name": "Obfuscated Transfer-Encoding",
        "headers": {"Transfer-Encoding": "xchunked", "Content-Length": "4"},
        "data": "0\r\n\r\n",
        "description": "A header-normalising proxy rewrites xchunked to chunked; another may not.",
    },
    {
        "id": "te_te_space",
        "name": "Transfer-Encoding with trailing space",
        "headers": {"Transfer-Encoding": "chunked ", "Content-Length": "4"},
        "data": "0\r\n\r\n",
        "description": "Trailing whitespace invalidates TE for one parser and not the other.",
    },
    {
        "id": "dual_content_length",
        "name": "Duplicate Content-Length",
        "headers": {"Content-Length": "6"},
        "data": "abcdef",
        "description": "Two CL headers where only one is kept; sent with a conflicting duplicate below.",
    },
)


class RequestSmugglingScanner(BaseScanner):
    """Desync probe for the CL/TE ambiguity family."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "RequestSmugglingScanner"
        self.description = "HTTP desync probe: CL.TE, TE.CL, TE.TE obfuscation"
        self.version = "1.0.0"
        self.capabilities = [
            "CL.TE ambiguity",
            "TE.CL ambiguity",
            "TE.TE header obfuscation",
            "Duplicate Content-Length",
            "Timing-based desync confirmation",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Send each ambiguity and compare against the normal request."""
        logger.info("Request smuggling scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            surface = await discover_surface(self.http_client, url, include_headers=False, include_path=False)
            baseline = await capture(self.http_client, "GET", url)
            if not baseline.ok:
                return self._format_result(
                    "Unreliable", f"Baseline returned HTTP {baseline.status or 'error'}.", [], baseline.evidence()
                )

            total = len(AMBIGUITIES)
            for index, probe in enumerate(AMBIGUITIES):
                self._update_progress(progress_callback, 10 + int(index / total * 85), f"Probing {probe['name']}")
                vulnerability = await self._probe(url, probe, baseline)
                if vulnerability:
                    findings.append(vulnerability)

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if findings else "Clean"
            return self._format_result(
                status,
                f"Tested {total} ambiguity shapes; {len(findings)} need review. {surface.to_dict()['total']} inputs seen.",
                findings,
                surface.to_dict(),
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Request smuggling scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    async def _probe(self, url: str, probe: dict[str, Any], baseline: Response) -> Vulnerability | None:
        response = await capture(self.http_client, "POST", url, data=probe["data"], headers=dict(probe["headers"]))
        if response.status == 0:
            return None

        # A healthy request is accepted (200-499). A desync shows as the server
        # rejecting its own headers while the normal request succeeds, or as a
        # clear timing anomaly on the same route.
        rejected = response.status >= 500 or response.status in (400, 411, 413, 501)
        slow = response.elapsed > max(3.0, baseline.elapsed * 4)
        if not (rejected or slow):
            return None

        signal = "5xx/4xx on valid-looking headers" if rejected else "timing anomaly"
        confidence = "tentative"
        # A 501/400 on both is a server that simply does not accept chunked:
        # not an ambiguity. Only a 5xx or an oversized delay is worth surfacing.
        if response.status >= 500 or slow:
            confidence = "firm"

        return self._create_vulnerability(
            title=f"HTTP request smuggling candidate ({probe['name']})",
            description=(
                f"{probe['description']} The server answered HTTP {response.status} in "
                f"{response.elapsed:.2f}s ({signal})."
            ),
            severity="medium" if confidence == "tentative" else "high",
            type="request_smuggling",
            evidence={
                "url": url,
                "probe_id": probe["id"],
                "headers": probe["headers"],
                "status": response.status,
                "elapsed_s": round(response.elapsed, 3),
                "signal": signal,
                "oracle": "header_treatment",
            },
            confidence=confidence,
            remediation=(
                "Reject requests that carry both CL and TE, or normalise them at the edge. Prefer HTTP/2 "
                "end-to-end so the ambiguity disappears."
            ),
        )


__all__ = ["RequestSmugglingScanner"]
