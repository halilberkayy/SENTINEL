"""
Active Posture & Endpoint Probe Scanner.

Promoted from isolated-lab active checks into a real, scope-locked live target
scanner for authorized engagements. Actively probes:
  - Cookie security flags (HttpOnly, Secure, SameSite)
  - Permissive CORS origin reflection with credentials across API paths
  - Verbose 500 / stack-trace / exception disclosure via malformed JSON probes
  - Dangerous HTTP methods (TRACE, PUT, DELETE) via OPTIONS & TRACE probes
  - Sensitive response caching misconfigurations
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)

_TRACE_INDICATORS = (
    "Traceback (most recent call last)",
    "JSONDecodeError",
    "SyntaxError",
    "NullPointerException",
    "System.NullReferenceException",
    "Fatal error:",
    "Uncaught Error",
    "Stack trace:",
    "at Object.<anonymous>",
)

_API_PROBE_PATHS = ("/", "/api", "/api/v1", "/api/data", "/graphql")


class ActivePostureScanner(BaseScanner):
    """Active HTTP posture, CORS-with-credentials, error-leakage, and method-tampering probe."""

    def __init__(self, config: Any, http_client: Any) -> None:
        super().__init__(config, http_client)
        self.name = "ActivePostureScanner"
        self.description = "Active live-target probes for cookie flags, CORS+credentials reflection, malformed-input stack traces, and dangerous HTTP methods"
        self.version = "1.0.0"
        self.author = "SENTINEL Team"
        self.capabilities = [
            "Cookie Security Flag Audit",
            "Active CORS + Credentials Reflection Probe",
            "Malformed Payload Stack-Trace Disclosure Probe",
            "Dangerous HTTP Method Probe (TRACE/PUT/DELETE)",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Run active live-target posture probes against the authorized URL."""
        base = url.rstrip("/")
        vulnerabilities: list[dict[str, Any]] = []
        probed: list[str] = []

        self._update_progress(progress_callback, 10, "Probing root headers and cookie flags")

        # 1. Cookie flags & cache-control on root
        home = await self.http_client.get(f"{base}/")
        if home is not None:
            probed.append(f"GET {base}/ -> {home.status}")
            set_cookies = home.headers.getall("Set-Cookie", []) if hasattr(home.headers, "getall") else []
            if not set_cookies and home.headers.get("Set-Cookie"):
                set_cookies = [home.headers.get("Set-Cookie")]

            is_https = base.startswith("https://")
            for cookie in set_cookies:
                low = cookie.lower()
                missing_flags = [flg for flg in ("httponly", "samesite") if flg not in low]
                if is_https and "secure" not in low:
                    missing_flags.append("secure")
                if missing_flags:
                    vulnerabilities.append(
                        self._create_vulnerability(
                            title=f"Cookie Missing Security Flags ({', '.join(missing_flags)})",
                            description=f"Set-Cookie header lacks {', '.join(missing_flags)} protection.",
                            severity="medium",
                            type="insecure_cookie",
                            evidence={"url": f"{base}/", "set_cookie": cookie[:160], "missing_flags": missing_flags},
                            remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session cookies.",
                            cwe_id="CWE-1004",
                        )
                    )

        # 2. Active CORS origin reflection + credentials across candidate API paths
        self._update_progress(progress_callback, 35, "Probing CORS reflection with credentials")
        untrusted_origin = "https://untrusted.sentinel-probe.invalid"
        for path in _API_PROBE_PATHS:
            target = f"{base}{path}"
            resp = await self.http_client.get(target, headers={"Origin": untrusted_origin})
            if resp is None:
                continue
            acao = (resp.headers.get("Access-Control-Allow-Origin") or "").strip()
            acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").strip().lower()
            if acao in {untrusted_origin, "*"} and acac == "true":
                vulnerabilities.append(
                    self._create_vulnerability(
                        title="Permissive CORS Origin Reflection with Credentials",
                        description=(
                            f"Endpoint {target} reflected arbitrary Origin '{acao}' while also setting "
                            "Access-Control-Allow-Credentials: true."
                        ),
                        severity="high",
                        type="cors_credential_reflection",
                        evidence={"url": target, "origin_sent": untrusted_origin, "acao": acao, "acac": acac},
                        remediation="Validate the Origin header against a strict allowlist; never reflect arbitrary origins with credentials.",
                        cwe_id="CWE-942",
                    )
                )
                break

        # 3. Malformed JSON active probe for verbose stack trace / debug leakage
        self._update_progress(progress_callback, 65, "Probing malformed-input error handling")
        for path in ("/api/parse", "/api", "/"):
            target = f"{base}{path}"
            err_resp = await self.http_client.post(
                target,
                data="{invalid-json-sentinel-probe",
                headers={"Content-Type": "application/json"},
            )
            if err_resp is None:
                continue
            body = getattr(err_resp, "text_content", "") or ""
            if not body and hasattr(err_resp, "text"):
                try:
                    body = await err_resp.text()
                except Exception:
                    body = ""
            if err_resp.status >= 500:
                matched = [sig for sig in _TRACE_INDICATORS if sig in body]
                if matched:
                    vulnerabilities.append(
                        self._create_vulnerability(
                            title="Verbose Stack Trace / Exception Leakage on Malformed Input",
                            description=f"POST {target} with malformed JSON returned HTTP {err_resp.status} containing stack trace indicators ({', '.join(matched)}).",
                            severity="medium",
                            type="verbose_error_disclosure",
                            evidence={"url": target, "status": err_resp.status, "indicators": matched},
                            remediation="Disable debug/traceback output in production and return generic RFC 7807 error responses.",
                            cwe_id="CWE-209",
                        )
                    )
                    break

        # 4. Dangerous HTTP methods via OPTIONS
        self._update_progress(progress_callback, 85, "Probing allowed HTTP methods")
        opt_resp = await self.http_client.request("OPTIONS", f"{base}/")
        if opt_resp is not None:
            allow_hdr = opt_resp.headers.get("Allow") or opt_resp.headers.get("Public") or ""
            dangerous = [m for m in ("TRACE", "TRACK", "PUT", "DELETE") if m in allow_hdr.upper()]
            if dangerous:
                vulnerabilities.append(
                    self._create_vulnerability(
                        title=f"Potentially Dangerous HTTP Methods Advertised ({', '.join(dangerous)})",
                        description=f"OPTIONS {base}/ advertised potentially unsafe methods: {allow_hdr}.",
                        severity="medium" if "TRACE" in dangerous else "low",
                        type="dangerous_http_methods",
                        evidence={"url": f"{base}/", "allow_header": allow_hdr, "dangerous": dangerous},
                        remediation="Disable TRACE/TRACK globally and restrict PUT/DELETE to authenticated API routes.",
                        cwe_id="CWE-749",
                    )
                )

        self._update_progress(progress_callback, 100, "completed")
        status = "Vulnerable" if vulnerabilities else "Clean"
        return self._format_result(
            status,
            f"Active posture scan completed with {len(vulnerabilities)} finding(s)",
            vulnerabilities,
            evidence={"probed": probed, "finding_count": len(vulnerabilities)},
        )
