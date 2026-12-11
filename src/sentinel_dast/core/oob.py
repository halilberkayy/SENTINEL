"""
Out-of-band (OAST) session for blind vulnerability proof.

The listener manager in ``oob_listener`` models long-lived campaign listeners for
the database-backed API. Scanners need something different: a short-lived token
per scan, injected into payloads, that they can poll for hits and tear down.

Proof here is the strongest kind available: the target made a request to a host
it was told to call. No response parsing, no similarity thresholds, no ambiguity.

When no public callback host is configured the session reports ``available=False``
and scanners skip OOB vectors instead of sending ones that could never be proven.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

logger = logging.getLogger(__name__)

DEFAULT_POLL_INTERVAL = 2.0


@dataclass
class OOBHit:
    """One callback received for a token."""

    token: str
    source_ip: str | None = None
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    raw: str = ""


@dataclass
class OOBSession:
    """Per-scan OAST token registry."""

    base_url: str
    token: str
    available: bool = True
    hits: dict[str, list[OOBHit]] = field(default_factory=dict)
    max_wait: float = 8.0
    poll_interval: float = DEFAULT_POLL_INTERVAL
    auto_resolve_dns: bool = False

    # ── URL shapes ───────────────────────────────────────────────────
    @property
    def host(self) -> str:
        """Host component, for vectors that take a bare host (nslookup, curl)."""
        without_scheme = self.base_url.split("://", 1)[-1]
        return without_scheme.split("/", 1)[0].rstrip("/")

    def token_for(self, purpose: str) -> str:
        """A fresh token that is unique per payload, so hits can be attributed."""
        value = f"{self.token}-{purpose}-{secrets.token_hex(3)}"
        self.hits.setdefault(value, [])
        return value

    def url_for(self, token: str) -> str:
        return f"{self.base_url.rstrip('/')}/oob/{token}"

    def host_for(self, token: str) -> str:
        """Bare host for DNS-style vectors (``nslookup <host>``)."""
        return self.host

    def render(self, payload: str, purpose: str) -> tuple[str, str]:
        """
        Substitute the CANARY token in a payload.

        Returns ``(rendered_payload, tracker_token)``. Payload text ``http://CANARY/``
        becomes ``http://<listener>/oob/<token>``; ``CANARY`` alone becomes the host.
        """
        token = self.token_for(purpose)
        if "http://CANARY" in payload or "https://CANARY" in payload:
            payload = payload.replace("http://CANARY", self.url_for(token)).replace(
                "https://CANARY", self.url_for(token)
            )
        elif "CANARY.sentinel-dns.invalid" in payload:
            payload = payload.replace("CANARY", token)
        return payload.replace("CANARY", token), token

    # ── Hit bookkeeping ─────────────────────────────────────────────
    def record(self, token: str, source_ip: str | None = None, raw: str = "") -> None:
        self.hits.setdefault(token, []).append(OOBHit(token=token, source_ip=source_ip, raw=raw))

    def hit_for(self, token: str) -> OOBHit | None:
        found = self.hits.get(token) or []
        return found[0] if found else None

    def poll_tokens(self) -> list[str]:
        return [token for token, received in self.hits.items() if received]

    # ── Waiting ────────────────────────────────────────────────────
    async def wait_for(self, tokens: list[str], timeout: float | None = None) -> dict[str, OOBHit]:
        """Poll ``tokens`` until one answers or the budget runs out."""
        import asyncio

        budget = min(self.max_wait if timeout is None else timeout, 120)
        waited = 0.0
        interval = max(0.2, self.poll_interval)
        while waited < budget:
            answered = {token: self.hit_for(token) for token in tokens if self.hit_for(token)}
            if answered:
                return {token: hit for token, hit in answered.items() if hit is not None}
            await asyncio.sleep(interval)
            waited += interval
        return {}


def session_for(
    base_url: str | None,
    *,
    token_prefix: str = "scan",  # noqa: S107 - a grouping label, not a secret
    max_wait: float = 8.0,
) -> OOBSession:
    """
    Build a session from a configured callback base URL.

    ``base_url`` is normally ``SENTINEL_OOB_BASE_URL`` (an ngrok/Cloudflare tunnel
    pointed at the API's ``/api/v1/oob/callback/{listener}`` path, or an internal
    collector). ``None``/empty yields an unavailable session with the switch off.
    """
    # token_prefix is a label that groups hits, not a secret.
    cleaned = (base_url or "").strip()
    available = bool(cleaned)
    return OOBSession(
        base_url=cleaned or "",
        token=f"{token_prefix}-{secrets.token_hex(4)}",  # noqa: S107
        available=available,
        max_wait=max_wait,
    )


def expiry_hint(hours: int = 1) -> str:
    return (datetime.now(UTC) + timedelta(hours=hours)).strftime("%H:%M UTC")


__all__ = ["OOBHit", "OOBSession", "expiry_hint", "session_for"]
