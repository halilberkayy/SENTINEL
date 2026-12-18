"""
Blue Team Web Server Access Log Threat Analyzer.

Parses Apache/Nginx Combined Log Format (and JSON access logs) to detect active
attacks against defender infrastructure:
  - SQL Injection, XSS, Path Traversal, Command Injection, SSRF, and Webshell probes
  - Automated scanner User-Agents
  - Per-IP brute-force / 401-403-404 enumeration bursts
  - Generates actionable Nginx/UFW block recommendations and optional Incident handoff
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

_COMBINED_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Parameter names that usually carry a redirect target. The log analyzer only
# alerts, so OAuth's redirect_uri and callback are included; the generated WAF
# rule blocks and leaves them out (see detection_rules).
REDIRECT_PARAM_KEYWORDS = (
    "url",
    "uri",
    "next",
    "redirect",
    "return",
    "dest",
    "continue",
    "goto",
    "target",
    "forward",
    "callback",
)
_ABSOLUTE_TARGET_PREFIXES = ("http:", "https:", "//", "/\\", "\\")

# A request target longer than this is reported on its own: padding a request
# is a way to push a payload past inspection limits.
MAX_PATH_LENGTH = 8192


def redirect_targets(path: str, keywords: tuple[str, ...] = REDIRECT_PARAM_KEYWORDS) -> list[str]:
    """Absolute URLs found in redirect-style query parameters of ``path``.

    Parsed rather than matched with a regex: log lines are attacker-controlled,
    and this stays linear in the length of the line with no length cut-off.
    """
    from urllib.parse import parse_qsl

    query = path.split("?", 1)[1] if "?" in path else ""
    targets = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        lowered = name.lower()
        if any(keyword in lowered for keyword in keywords) and value.lstrip().lower().startswith(
            _ABSOLUTE_TARGET_PREFIXES
        ):
            targets.append(value.strip())
    return targets


class _RedirectMatcher:
    """Duck-types ``re.Pattern.search`` for the signature table."""

    def search(self, path: str) -> bool:
        return bool(redirect_targets(path))


_ATTACK_SIGNATURES: list[tuple[str, str, str, str, re.Pattern[str] | _RedirectMatcher]] = [
    (
        "SQL Injection Probe",
        "high",
        "T1190",
        "sqli",
        re.compile(
            r"(?i)(union\s+(?:all\s+)?select|or\s+1\s*=\s*1|sleep\(\d+\)|benchmark\(|information_schema|'--"
            r"|\bwaitfor\s+delay|extractvalue\s*\(|updatexml\s*\(|pg_sleep\s*\(|'\s*(?:and|or)\s+[\w'(]"
            r"|\(\s*select\b|\bselect\s+(?:version|user|database|current_user|@@\w+)\b|['\")]\s*--)"
        ),
    ),
    (
        "Server-Side Template Injection Probe",
        "high",
        "T1190",
        "ssti",
        # Opening delimiters only: requiring the closing brace means a gap to
        # match, which is either unbounded (backtracking) or bounded (evadable).
        re.compile(r"(?i)(\{\{|\$\{|<%=|#\{|__(?:class|globals|builtins|subclasses|mro)__)"),
    ),
    (
        "Open Redirect Probe",
        "low",
        "T1566.002",
        "open_redirect",
        # An absolute URL in a redirect parameter. Legitimate flows do this too
        # (return URLs, OAuth redirect_uri), so pass the site's own hosts as
        # redirect_allow_hosts to keep only redirects that leave them.
        _RedirectMatcher(),
    ),
    (
        "Cross-Site Scripting (XSS) Probe",
        "medium",
        "T1190",
        "xss",
        re.compile(r"(?i)(<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)"),
    ),
    (
        "Path Traversal / LFI Attempt",
        "high",
        "T1190",
        "path_traversal",
        re.compile(r"(?i)(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|php://filter)"),
    ),
    (
        "OS Command Injection Attempt",
        "critical",
        "T1059",
        "cmd_injection",
        re.compile(r"(?i)(;\s*(?:id|whoami|cat|uname|wget|curl)\b|\|\s*(?:sh|bash|nc)\b|\$\(|`[^`]+`)"),
    ),
    (
        "SSRF / Cloud Metadata Probe",
        "critical",
        "T1552.005",
        "ssrf",
        re.compile(
            r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
            r"(?:file|gopher|dict|ldap|jar)://|=\s*https?://(?:127\.|localhost\b|0\.0\.0\.0|\[::))"
        ),
    ),
    (
        "NoSQL Operator Injection Attempt",
        "high",
        "T1190",
        "nosqli",
        re.compile(r"(?i)\$(?:ne|gt|gte|lt|lte|nin|regex|where|exists|expr)\b"),
    ),
    (
        "CRLF / Header Injection Attempt",
        "medium",
        "T1190",
        "crlf",
        re.compile("[\r\n\u560a\u560d]"),
    ),
    (
        "Sensitive File / Webshell Access Attempt",
        "high",
        "T1505.003",
        "webshell_or_secret_probe",
        re.compile(r"(?i)(/\.env|/\.git/config|/wp-config\.php|shell\.php|c99\.php|cmd\.jsp|/actuator/env)"),
    ),
]

_SCANNER_UA_RE = re.compile(r"(?i)(sqlmap|nikto|acunetix|nessus|masscan|zgrab|wpscan|dirbuster|gobuster|ffuf|nuclei)")


@dataclass
class LogAlert:
    """Detected threat event from access logs."""

    title: str
    category: str
    severity: str
    mitre_id: str
    source_ip: str
    count: int
    sample_paths: list[str] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "mitre_id": self.mitre_id,
            "source_ip": self.source_ip,
            "count": self.count,
            "sample_paths": self.sample_paths[:5],
            "recommendation": self.recommendation,
        }


def _parse_log_line(line: str) -> dict[str, Any] | None:
    clean = line.strip()
    if not clean:
        return None
    if clean.startswith("{"):
        try:
            obj = json.loads(clean)
            return {
                "ip": str(obj.get("remote_addr") or obj.get("client_ip") or obj.get("ip") or "unknown"),
                "method": str(obj.get("method") or "GET"),
                "path": str(obj.get("uri") or obj.get("path") or obj.get("request") or "/"),
                "status": int(obj.get("status") or 200),
                "ua": str(obj.get("user_agent") or obj.get("http_user_agent") or ""),
            }
        except (json.JSONDecodeError, ValueError, TypeError):
            return None

    m = _COMBINED_LOG_RE.match(clean)
    if not m:
        return None
    return {
        "ip": m.group("ip"),
        "method": m.group("method"),
        "path": m.group("path"),
        "status": int(m.group("status")),
        "ua": m.group("ua") or "",
    }


def redirect_leaves_allowed_hosts(path: str, allow_hosts: set[str]) -> bool:
    """True if any redirect parameter in ``path`` points outside ``allow_hosts`` (and their subdomains)."""
    from urllib.parse import urlsplit

    for target in redirect_targets(path):
        value = target.replace("\\", "/")
        host = (urlsplit(value if "://" in value else "http:" + value.lstrip(":")).hostname or "").lower()
        if not host or not any(host == h or host.endswith("." + h) for h in allow_hosts):
            return True
    return False


def analyze_access_logs(
    log_text: str,
    brute_force_threshold: int = 10,
    redirect_allow_hosts: list[str] | None = None,
) -> dict[str, Any]:
    """Analyze Apache/Nginx or JSON access logs for active attacks and suspicious IPs.

    ``redirect_allow_hosts``: the site's own host names. Redirect parameters that
    point at them are normal; only redirects leaving them raise an alert.
    """
    allow_hosts = {h.strip().lower() for h in (redirect_allow_hosts or []) if h.strip()}
    parsed_lines = 0
    ip_total: Counter[str] = Counter()
    ip_errors: Counter[str] = Counter()
    ip_scanner_ua: dict[str, set[str]] = defaultdict(set)
    # Key: (ip, category) -> dict
    attack_buckets: dict[tuple[str, str], dict[str, Any]] = {}

    for raw_line in log_text.splitlines():
        entry = _parse_log_line(raw_line)
        if entry is None:
            continue
        parsed_lines += 1
        ip = entry["ip"]
        path = unquote(entry["path"])
        status = entry["status"]
        ua = entry["ua"]

        ip_total[ip] += 1
        if status in {401, 403, 404, 429}:
            ip_errors[ip] += 1

        if ua:
            ua_match = _SCANNER_UA_RE.search(ua)
            if ua_match:
                ip_scanner_ua[ip].add(ua_match.group(1).lower())

        hits = [(t, sev, m, c) for t, sev, m, c, pattern in _ATTACK_SIGNATURES if pattern.search(path)]
        if len(path) > MAX_PATH_LENGTH:
            hits.append(("Oversized Request Line", "low", "T1190", "oversized_request"))
        for title, severity, mitre_id, category in hits:
            if category == "open_redirect" and allow_hosts and not redirect_leaves_allowed_hosts(path, allow_hosts):
                continue
            key = (ip, category)
            bucket = attack_buckets.setdefault(
                key,
                {
                    "title": title,
                    "category": category,
                    "severity": severity,
                    "mitre_id": mitre_id,
                    "ip": ip,
                    "count": 0,
                    "samples": [],
                },
            )
            bucket["count"] += 1
            if len(bucket["samples"]) < 5 and path not in bucket["samples"]:
                bucket["samples"].append(path[:200])

    alerts: list[LogAlert] = []
    malicious_ips: set[str] = set()

    for bucket in attack_buckets.values():
        malicious_ips.add(bucket["ip"])
        alerts.append(
            LogAlert(
                title=f"{bucket['title']} from {bucket['ip']}",
                category=bucket["category"],
                severity=bucket["severity"],
                mitre_id=bucket["mitre_id"],
                source_ip=bucket["ip"],
                count=bucket["count"],
                sample_paths=bucket["samples"],
                recommendation=f"Block IP {bucket['ip']} at WAF/firewall and inspect targeted endpoints.",
            )
        )

    for ip, err_count in ip_errors.items():
        if err_count >= brute_force_threshold:
            malicious_ips.add(ip)
            alerts.append(
                LogAlert(
                    title=f"Brute-Force / Enumeration Burst from {ip} ({err_count} error responses)",
                    category="brute_force_burst",
                    severity="high",
                    mitre_id="T1110",
                    source_ip=ip,
                    count=err_count,
                    sample_paths=[],
                    recommendation=f"Rate-limit or temporarily ban {ip} (HTTP 401/403/404 spike: {err_count}).",
                )
            )

    for ip, tools in ip_scanner_ua.items():
        malicious_ips.add(ip)
        alerts.append(
            LogAlert(
                title=f"Automated Scanner User-Agent Detected from {ip} ({', '.join(sorted(tools))})",
                category="scanner_user_agent",
                severity="medium",
                mitre_id="T1595",
                source_ip=ip,
                count=ip_total[ip],
                sample_paths=[],
                recommendation=f"Verify whether {ip} is an authorized pentest source; otherwise block.",
            )
        )

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    alerts.sort(key=lambda a: (sev_rank.get(a.severity, 0), a.count), reverse=True)

    sorted_ips = sorted(malicious_ips)
    return {
        "analyzed_at": datetime.now(UTC).isoformat(),
        "lines_parsed": parsed_lines,
        "unique_ips": len(ip_total),
        "alert_count": len(alerts),
        "suspicious_ips": sorted_ips,
        "alerts": [a.to_dict() for a in alerts],
        "mitigation_commands": {
            "nginx_deny": "\n".join(f"deny {ip};" for ip in sorted_ips),
            "ufw_block": "\n".join(f"sudo ufw deny from {ip} to any" for ip in sorted_ips),
        },
    }
