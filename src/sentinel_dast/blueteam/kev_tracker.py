"""
Blue Team CISA KEV & 2025/2026 Critical Server Vulnerability Intelligence Engine.

Provides purely defensive, passive threat-intelligence matching:
  - Curated 2025-2026 high-impact server & edge infrastructure advisory baseline (CISA KEV / BOD 26-04)
  - Optional live synchronization with the official CISA KEV JSON feed
  - OWASP Top 10:2025 (Web) & OWASP Top 10 for LLM/GenAI reference mappings
  - Passive banner/technology matching to flag known-exploited software and provide triage checklists
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import aiohttp

logger = logging.getLogger(__name__)

CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Curated 2025-2026 high-impact server, edge, and web infrastructure advisories
BUILTIN_KEV_ADVISORIES: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2025-25249",
        "vendor": "Fortinet",
        "product": "FortiOS",
        "keywords": ["fortios", "fortigate", "fortinet"],
        "severity": "critical",
        "cwe_id": "CWE-122",
        "summary": "Pre-authentication heap-based buffer overflow in FortiOS cw_acd daemon actively exploited in the wild.",
        "remediation": "Upgrade FortiOS immediately per Fortinet PSIRT advisory and perform forensic IOC triage (BOD 26-04).",
        "year": 2025,
    },
    {
        "cve_id": "CVE-2025-61624",
        "vendor": "Fortinet",
        "product": "FortiOS / FortiProxy",
        "keywords": ["fortios", "fortiproxy", "fortinet"],
        "severity": "critical",
        "cwe_id": "CWE-22",
        "summary": "Path traversal flaw across Fortinet edge appliances leveraged for persistent memory-resident implants.",
        "remediation": "Patch edge appliances, rotate management credentials, and inspect for unauthorized implants.",
        "year": 2025,
    },
    {
        "cve_id": "CVE-2026-104286",
        "vendor": "Fortinet",
        "product": "FortiMail",
        "keywords": ["fortimail", "fortinet"],
        "severity": "critical",
        "cwe_id": "CWE-434",
        "summary": "Unauthenticated file-write/RCE vulnerability in FortiMail perimeter mail gateways.",
        "remediation": "Apply vendor emergency patch and restrict administrative interfaces to internal management VLANs.",
        "year": 2026,
    },
    {
        "cve_id": "CVE-2026-111357",
        "vendor": "Ivanti",
        "product": "Connect Secure",
        "keywords": ["ivanti", "connect secure", "pulse"],
        "severity": "critical",
        "cwe_id": "CWE-306",
        "summary": "Missing authentication / privilege escalation vulnerability in Ivanti Connect Secure VPN gateways.",
        "remediation": "Apply Ivanti security update, run Integrity Checker Tool (ICT), and revoke active VPN sessions.",
        "year": 2026,
    },
    {
        "cve_id": "CVE-2026-129448",
        "vendor": "Apache",
        "product": "Apache Roller / Java Web Stack",
        "keywords": ["apache roller", "xml-rpc", "tomcat", "apache"],
        "severity": "critical",
        "cwe_id": "CWE-502",
        "summary": "Unauthenticated deserialization of untrusted data in XML-RPC endpoints allowing remote code execution.",
        "remediation": "Disable unused XML-RPC endpoints, apply Apache security release, and restrict deserialization classes.",
        "year": 2026,
    },
    {
        "cve_id": "CVE-2025-29927",
        "vendor": "Vercel",
        "product": "Next.js",
        "keywords": ["next.js", "nextjs", "x-powered-by: next.js"],
        "severity": "critical",
        "cwe_id": "CWE-287",
        "summary": "Middleware authorization bypass via crafted x-middleware-subrequest header in self-hosted Next.js deployments.",
        "remediation": "Upgrade Next.js to patched release (14.2.25+ / 15.2.3+) and strip external x-middleware-subrequest headers at the reverse proxy/WAF.",
        "year": 2025,
    },
]

OWASP_2025_STANDARDS: dict[str, list[dict[str, str]]] = {
    "web_top_10_2025": [
        {"id": "A01:2025", "name": "Broken Access Control (incl. SSRF)"},
        {"id": "A02:2025", "name": "Security Misconfiguration"},
        {"id": "A03:2025", "name": "Software Supply Chain Failures"},
        {"id": "A04:2025", "name": "Cryptographic Failures"},
        {"id": "A05:2025", "name": "Injection"},
        {"id": "A06:2025", "name": "Insecure Design"},
        {"id": "A07:2025", "name": "Authentication Failures"},
        {"id": "A08:2025", "name": "Software or Data Integrity Failures"},
        {"id": "A09:2025", "name": "Security Logging and Alerting Failures"},
        {"id": "A10:2025", "name": "Mishandling of Exceptional Conditions"},
    ],
    "llm_top_10_2025": [
        {"id": "LLM01", "name": "Prompt Injection"},
        {"id": "LLM02", "name": "Sensitive Information Disclosure"},
        {"id": "LLM03", "name": "Excessive Agency"},
        {"id": "LLM04", "name": "Supply Chain Vulnerabilities"},
        {"id": "LLM05", "name": "Data and Model Poisoning"},
        {"id": "LLM06", "name": "Unbounded Consumption"},
        {"id": "LLM07", "name": "Misinformation"},
        {"id": "LLM08", "name": "Hidden Context / System Prompt Exposure"},
        {"id": "LLM09", "name": "Vector and Embedding Weaknesses"},
        {"id": "LLM10", "name": "Improper Output Handling"},
    ],
}


async def fetch_live_cisa_kev(limit: int = 50, timeout: int = 12) -> list[dict[str, Any]]:
    """Fetch latest entries from the official CISA KEV JSON feed (defensive read-only lookup)."""
    client_timeout = aiohttp.ClientTimeout(total=timeout)
    try:
        async with (
            aiohttp.ClientSession(timeout=client_timeout) as session,
            session.get(CISA_KEV_FEED_URL) as resp,
        ):
            if resp.status != 200:
                return []
            data = await resp.json()
            vulns = data.get("vulnerabilities", [])
            vulns_sorted = sorted(vulns, key=lambda v: str(v.get("dateAdded", "")), reverse=True)
            return [
                {
                    "cve_id": str(v.get("cveID", "")),
                    "vendor": str(v.get("vendorProject", "")),
                    "product": str(v.get("product", "")),
                    "severity": "critical",
                    "summary": str(v.get("shortDescription", "")),
                    "remediation": str(v.get("requiredAction", "")),
                    "date_added": str(v.get("dateAdded", "")),
                    "due_date": str(v.get("dueDate", "")),
                    "source": "cisa_kev_live",
                }
                for v in vulns_sorted[:limit]
            ]
    except Exception as exc:
        logger.debug("Live CISA KEV feed fetch skipped/failed: %s", exc)
        return []


def match_technologies_against_kev(
    technologies: list[str],
    live_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Passively match detected server headers/tech banners against 2025-2026 KEV advisories."""
    normalized = [t.strip().lower() for t in technologies if t and t.strip()]
    matched: list[dict[str, Any]] = []
    seen_cves: set[str] = set()

    for adv in BUILTIN_KEV_ADVISORIES:
        if any(kw in tech for tech in normalized for kw in adv["keywords"]):
            if adv["cve_id"] not in seen_cves:
                seen_cves.add(adv["cve_id"])
                matched.append({**adv, "source": "sentinel_2025_2026_baseline"})

    for entry in live_entries or []:
        vendor_prod = f"{entry.get('vendor', '')} {entry.get('product', '')}".lower()
        if any(tech in vendor_prod or (len(tech) >= 4 and tech in vendor_prod) for tech in normalized):
            cid = str(entry.get("cve_id", ""))
            if cid and cid not in seen_cves:
                seen_cves.add(cid)
                matched.append(entry)

    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "technologies_checked": normalized,
        "match_count": len(matched),
        "advisories": matched,
        "triage_guidance": (
            "Verify exact installed versions, apply vendor patches immediately, and perform forensic IOC triage "
            "(BOD 26-04) if any matched component was internet-exposed prior to patching."
        ),
    }
