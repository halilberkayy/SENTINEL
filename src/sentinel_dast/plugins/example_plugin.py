"""
Custom HTTP security posture & information disclosure plugin.

Performs live, non-intrusive HTTP inspection of the target URL for missing
security headers and server/framework version disclosure.
"""

from __future__ import annotations

import logging
from typing import Any

import aiohttp

from sentinel_dast.plugins.manager import PluginCapability, PluginInterface

logger = logging.getLogger(__name__)

_REQUIRED_HEADERS: dict[str, tuple[str, str]] = {
    "strict-transport-security": (
        "medium",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to enforce HTTPS.",
    ),
    "content-security-policy": (
        "medium",
        "Define a restrictive Content-Security-Policy header to mitigate XSS and data injection.",
    ),
    "x-content-type-options": (
        "low",
        "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    "x-frame-options": (
        "low",
        "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking.",
    ),
}

_DISCLOSURE_HEADERS: tuple[str, ...] = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


class ExampleScannerPlugin(PluginInterface):
    """HTTP security header and banner disclosure scanner plugin."""

    def __init__(self) -> None:
        self.config: dict[str, Any] = {}
        self.timeout: int = 15
        self.max_requests: int = 10

    @property
    def name(self) -> str:
        return "http_posture_plugin"

    @property
    def version(self) -> str:
        return "1.1.0"

    @property
    def author(self) -> str:
        return "SENTINEL Security Team"

    @property
    def description(self) -> str:
        return "Inspects live HTTP responses for missing security headers and server banner disclosure."

    async def initialize(self, config: dict[str, Any]) -> None:
        """Initialize the plugin with configuration."""
        self.config = config
        self.timeout = int(config.get("timeout", 15))
        self.max_requests = int(config.get("max_requests", 10))
        logger.info("%s initialized (timeout=%ss)", self.name, self.timeout)

    async def scan(self, target: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
        """Perform a live HTTP security header and disclosure check against target."""
        url = target if target.startswith(("http://", "https://")) else f"https://{target}"
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        vulnerabilities: list[dict[str, Any]] = []
        status_code: int | None = None

        try:
            async with (
                aiohttp.ClientSession(timeout=timeout) as session,
                session.get(url, allow_redirects=True) as response,
            ):
                status_code = response.status
                headers_lower = {k.lower(): v for k, v in response.headers.items()}

                for header_name, (severity, remediation) in _REQUIRED_HEADERS.items():
                    if header_name not in headers_lower:
                        if header_name == "strict-transport-security" and not str(response.url).startswith("https://"):
                            continue
                        vulnerabilities.append(
                            {
                                "title": f"Missing Security Header: {header_name}",
                                "type": "security_misconfiguration",
                                "severity": severity,
                                "description": f"The response from {response.url} does not include the '{header_name}' security header.",
                                "evidence": {
                                    "url": str(response.url),
                                    "method": "GET",
                                    "status": status_code,
                                    "missing_header": header_name,
                                },
                                "remediation": remediation,
                            }
                        )

                for leak_header in _DISCLOSURE_HEADERS:
                    value = headers_lower.get(leak_header)
                    if value:
                        vulnerabilities.append(
                            {
                                "title": f"Server Information Disclosure via '{leak_header}'",
                                "type": "information_disclosure",
                                "severity": "info",
                                "description": f"The '{leak_header}' header exposes backend technology details: {value}",
                                "evidence": {
                                    "url": str(response.url),
                                    "method": "GET",
                                    "status": status_code,
                                    "header": f"{leak_header}: {value}",
                                },
                                "remediation": f"Remove or obfuscate the '{leak_header}' response header.",
                            }
                        )
        except Exception as exc:
            logger.warning("%s failed to scan %s: %s", self.name, url, exc)
            return {
                "status": "error",
                "target": url,
                "error": str(exc),
                "vulnerabilities": [],
                "scan_metadata": {
                    "plugin": self.name,
                    "version": self.version,
                    "requests_made": 1,
                },
            }

        return {
            "status": "completed",
            "target": url,
            "vulnerabilities": vulnerabilities,
            "scan_metadata": {
                "plugin": self.name,
                "version": self.version,
                "status_code": status_code,
                "requests_made": 1,
            },
        }

    def get_capabilities(self) -> list[PluginCapability]:
        """Get plugin capabilities."""
        return [
            PluginCapability(
                name="http_header_and_disclosure_check",
                description="Inspects live HTTP responses for missing security headers and banner disclosure",
                supported_platforms=["web"],
            ),
        ]

    def validate_config(self, config: dict[str, Any]) -> bool:
        """Validate plugin configuration."""
        return "timeout" in config

    async def cleanup(self) -> None:
        """Cleanup resources."""
        logger.debug("%s cleanup complete", self.name)
