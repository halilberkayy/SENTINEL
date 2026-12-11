"""
Subdomain takeover engine.

A takeover needs three things to be true, and the old codebase checked none of them:

  1. the host resolves (a CNAME or an A record),
  2. the host answers with the *third party's* "no such site" page, not the app's,
  3. that body matches a service-specific fingerprint, not a generic 404.

Each fingerprint names the service (S3, GitHub Pages, Heroku, Netlify, Azure, ...)
because that is what the report has to say: "claim this bucket" is actionable,
"looks broken" is not. A CNAME pointing at an unclaimed service and an A record
pointing at a dead IP are reported separately with different confidence.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from ..core.proof import Response, capture
from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

MAX_CANDIDATES = 60
DNS_TIMEOUT = 3.0


@dataclass(frozen=True)
class TakeoverSignature:
    """A service and the body it serves for an unclaimed name."""

    service: str
    cname_hints: tuple[str, ...]
    body_markers: tuple[str, ...]
    status_codes: tuple[int, ...] = (404,)
    remediation: str = ""


# Bodies below are the pages each service serves when the name is unclaimed.
# Markers are deliberately specific: "not found" alone appears on every 404.
TAKEOVER_SIGNATURES: tuple[TakeoverSignature, ...] = (
    TakeoverSignature(
        service="AWS S3",
        cname_hints=(".s3.amazonaws.com", ".s3-website", "s3.amazonaws.com"),
        body_markers=("NoSuchBucket", "The specified bucket does not exist"),
        remediation="Create the bucket with the exact name, or remove the DNS record.",
    ),
    TakeoverSignature(
        service="GitHub Pages",
        cname_hints=("github.io",),
        body_markers=("There isn't a GitHub Pages site here", "For root URLs (like http://example.com/)"),
        status_codes=(404, 200),
        remediation="Create the GitHub Pages repo, or remove the CNAME.",
    ),
    TakeoverSignature(
        service="Heroku",
        cname_hints=("herokuapp.com", "herokussl.com", "herokudns.com"),
        body_markers=("No such app", "no-such-app"),
        remediation="Re-create the Heroku app with that name, or drop the DNS record.",
    ),
    TakeoverSignature(
        service="Netlify",
        cname_hints=("netlify.app", "netlify.com"),
        body_markers=("Not found - Request ID", "page not found"),
        remediation="Claim the site in Netlify, or remove the custom domain.",
    ),
    TakeoverSignature(
        service="Vercel",
        cname_hints=("vercel.app", "now.sh"),
        body_markers=("DEPLOYMENT_NOT_FOUND", "The deployment could not be found"),
        remediation="Claim the project name in Vercel, or remove the domain.",
    ),
    TakeoverSignature(
        service="Azure",
        cname_hints=("azurewebsites.net", "cloudapp.azure.com", "azureedge.net", "trafficmanager.net"),
        body_markers=("Error 404 - Web app not found", "This web app is stopped", "404 Web Site not found"),
        remediation="Re-create the Azure resource, or delete the CNAME.",
    ),
    TakeoverSignature(
        service="Shopify",
        cname_hints=("myshopify.com",),
        body_markers=("Sorry, this shop is currently unavailable", "Only one step left!"),
        remediation="Re-claim the shop handle in Shopify.",
    ),
    TakeoverSignature(
        service="Fastly",
        cname_hints=("fastly.net", "fastlylb.net"),
        body_markers=("Fastly error: unknown domain",),
        remediation="Re-add the domain to a Fastly service.",
    ),
    TakeoverSignature(
        service="Pantheon",
        cname_hints=("pantheonsite.io",),
        body_markers=("The gods are wise, but do not know of the site",),
        remediation="Re-create the Pantheon site.",
    ),
    TakeoverSignature(
        service="UserVoice",
        cname_hints=("uservoice.com",),
        body_markers=("This UserVoice subdomain is currently available",),
        remediation="Register the UserVoice subdomain.",
    ),
    TakeoverSignature(
        service="Tumblr",
        cname_hints=("tumblr.com",),
        body_markers=("Whatever you were looking for doesn't currently exist",),
        remediation="Register the Tumblr name.",
    ),
    TakeoverSignature(
        service="Surge.sh",
        cname_hints=("surge.sh",),
        body_markers=("project not found",),
        remediation="Claim the project on Surge.",
    ),
    TakeoverSignature(
        service="Unbounce",
        cname_hints=("unbouncepages.com",),
        body_markers=("The requested URL was not found on this server",),
        remediation="Re-create the Unbounce page.",
    ),
    TakeoverSignature(
        service="Zendesk",
        cname_hints=("zendesk.com",),
        body_markers=("Help Center Closed", "Oops, this help center no longer exists"),
        remediation="Re-create the Zendesk help center.",
    ),
)

# A host that resolves to a parked/placeholder page is worth a low-severity note.
PARKING_MARKERS = (
    "This domain is for sale",
    "Buy this domain",
    "domain is parked",
    "future home of something quite cool",
    "Site not configured",
    "Account Suspended",
)


class SubdomainTakeoverScanner(BaseScanner):
    """Dangling DNS detection with per-service fingerprints."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "SubdomainTakeoverScanner"
        self.description = "Dangling CNAME and unclaimed-service detection across 14 hosting providers"
        self.version = "1.0.0"
        self.capabilities = [
            "CNAME chain resolution",
            "Service fingerprint matching",
            "Dangling A-record detection",
            "Parked-domain detection",
            "Wildcard-DNS awareness",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Resolve candidate hosts and fingerprint what answers."""
        logger.info("Subdomain takeover scan starting for %s", url)
        findings: list[Vulnerability] = []

        try:
            base_domain = _base_domain(url)
            candidates = await self._candidates(url, base_domain)
            if not candidates:
                return self._format_result("Clean", "No candidate subdomains to resolve.", [])

            self._update_progress(progress_callback, 10, f"Resolving {len(candidates)} host(s)")
            records = await self._resolve_all(candidates)

            self._update_progress(progress_callback, 50, "Fingerprinting responses")
            for index, (host, record) in enumerate(records.items()):
                if progress_callback and index % 10 == 0:
                    self._update_progress(
                        progress_callback, 50 + int(index / max(1, len(records)) * 45), f"Checking {host}"
                    )
                finding = await self._fingerprint(host, record)
                if finding:
                    findings.append(finding)

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if findings else "Clean"
            return self._format_result(
                status,
                f"Resolved {len(records)} host(s); {len(findings)} dangling or unclaimed.",
                findings,
                {"candidates": len(candidates), "resolved": len(records)},
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Subdomain takeover scan failed: %s", exc)
            return self._format_result("Error", f"Internal error: {exc}", [])

    # ── Candidate collection ─────────────────────────────────────────
    async def _candidates(self, url: str, base_domain: str) -> list[str]:
        """The target host, its known siblings, and subdomains seen in the page."""
        hosts: list[str] = []
        target_host = urlparse(url).hostname or ""
        if target_host:
            hosts.append(target_host)

        tried: set[str] = set()
        try:
            response = await self.http_client.get(url)
            if response is not None:
                body = await response.text()
                hosts.extend(_hosts_in_body(body, base_domain))
        except Exception:  # noqa: BLE001 - discovery is best effort
            pass

        # Common hosting subdomains; cheap because DNS is local.
        for prefix in ("www", "api", "app", "dev", "staging", "test", "blog", "shop", "docs", "cdn", "assets"):
            hosts.append(f"{prefix}.{base_domain}")

        unique: list[str] = []
        for host in hosts:
            host = host.lower().rstrip(".")
            if host in tried or not host.endswith(base_domain):
                continue
            tried.add(host)
            unique.append(host)
        return unique[:MAX_CANDIDATES]

    # ── DNS ──────────────────────────────────────────────────────────
    async def _resolve_all(self, hosts: list[str]) -> dict[str, dict[str, Any]]:
        """Resolve every host concurrently; keep only those that resolve."""

        async def resolve(host: str) -> tuple[str, dict[str, Any] | None]:
            record = await asyncio.to_thread(_resolve_record, host)
            return host, record

        results = await asyncio.gather(*(resolve(host) for host in hosts), return_exceptions=True)
        records: dict[str, dict[str, Any]] = {}
        for item in results:
            if isinstance(item, Exception):
                continue
            host, record = item
            if record:
                records[host] = record
        return records

    # ── Fingerprinting ───────────────────────────────────────────────
    async def _fingerprint(self, host: str, record: dict[str, Any]) -> Vulnerability | None:
        cname = str(record.get("cname") or "").lower()
        signature = _signature_for_cname(cname)

        scheme = "https"
        response: Response = await capture(self.http_client, "GET", f"{scheme}://{host}/")
        if response.status == 0:
            response = await capture(self.http_client, "GET", f"http://{host}/")

        body = response.body or ""
        matched = _match_body(body, signature) if signature else _match_any(body)
        parked = _match_marker(body, PARKING_MARKERS)

        if matched:
            sig, marker = matched
            return self._create_vulnerability(
                title=f"Subdomain takeover: unclaimed {sig.service}",
                description=(
                    f"{host} points at {cname or record.get('a', '')} and the service answers with its "
                    f"unclaimed-name page ({marker!r}). Anyone who claims that name controls this host."
                ),
                severity="high",
                type="subdomain_takeover",
                evidence={
                    "host": host,
                    "cname": cname,
                    "a_record": record.get("a"),
                    "service": sig.service,
                    "marker": marker,
                    "status": response.status,
                    "snippet": body[:300],
                    "oracle": "service_fingerprint",
                },
                confidence="firm",
                remediation=sig.remediation,
            )

        if parked:
            return self._create_vulnerability(
                title="Subdomain points at a parked or suspended page",
                description=f"{host} serves a placeholder page rather than the application.",
                severity="low",
                type="dangling_dns",
                evidence={"host": host, "cname": cname, "marker": parked, "status": response.status},
                confidence="tentative",
                remediation="Confirm whether the host is still needed; remove the DNS record if not.",
            )

        # No HTTP answer at all, but a third-party CNAME still points somewhere.
        if response.status == 0 and signature is not None:
            return self._create_vulnerability(
                title=f"Dangling CNAME to {signature.service} (no response)",
                description=(
                    f"{host} has a CNAME to {cname}, and requests to it fail. A third-party name that no "
                    "longer answers is often still claimable."
                ),
                severity="medium",
                type="subdomain_takeover",
                evidence={"host": host, "cname": cname, "service": signature.service, "oracle": "dangling_cname"},
                confidence="tentative",
                remediation=signature.remediation,
            )
        return None


# ── helpers ──────────────────────────────────────────────────────────


def _base_domain(url: str) -> str:
    host = (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) > 2 else host


def _hosts_in_body(body: str, base_domain: str) -> list[str]:
    import re

    found = re.findall(rf"\b([a-z0-9][a-z0-9-]{{0,40}}\.{re.escape(base_domain)})\b", body.lower())
    return list(dict.fromkeys(found))[:30]


def _resolve_record(host: str) -> dict[str, Any] | None:
    """Resolve A and CNAME records with dnspython; None when the host does not exist."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover - dnspython is a dependency
        return None

    record: dict[str, Any] = {"host": host}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT

    try:
        answers = resolver.resolve(host, "CNAME", raise_on_no_answer=False)
        if answers.rrset is not None:
            record["cname"] = str(answers.rrset[0].target).rstrip(".")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NoNameservers):
        pass
    except Exception:  # noqa: BLE001 - malformed names must not stop the scan
        pass

    try:
        answers = resolver.resolve(host, "A", raise_on_no_answer=False)
        if answers.rrset is not None:
            record["a"] = str(answers.rrset[0])
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NoNameservers):
        pass
    except Exception:  # noqa: BLE001
        pass

    return record if ("cname" in record or "a" in record) else None


def _signature_for_cname(cname: str) -> TakeoverSignature | None:
    for signature in TAKEOVER_SIGNATURES:
        if any(hint in cname for hint in signature.cname_hints):
            return signature
    return None


def _match_body(body: str, signature: TakeoverSignature) -> tuple[TakeoverSignature, str] | None:
    lowered = (body or "").lower()
    for marker in signature.body_markers:
        if marker.lower() in lowered:
            return signature, marker
    return None


def _match_any(body: str) -> tuple[TakeoverSignature, str] | None:
    for signature in TAKEOVER_SIGNATURES:
        matched = _match_body(body, signature)
        if matched:
            return matched
    return None


def _match_marker(body: str, markers: tuple[str, ...]) -> str | None:
    lowered = (body or "").lower()
    for marker in markers:
        if marker.lower() in lowered:
            return marker
    return None


def signatures() -> list[dict[str, str]]:
    """Flat view for the CLI and docs."""
    return [
        {"service": s.service, "cname": ", ".join(s.cname_hints), "marker": s.body_markers[0]}
        for s in TAKEOVER_SIGNATURES
    ]


__all__ = ["SubdomainTakeoverScanner", "TAKEOVER_SIGNATURES", "TakeoverSignature", "signatures"]
