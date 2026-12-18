"""
Advanced Directory and File Discovery module - ENHANCED
"""

import logging
import re
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin

from .base_scanner import BaseScanner, Vulnerability

logger = logging.getLogger(__name__)

# Probed on every run, ahead of the wordlist slice, and read with GET: on a
# catch-all server (an SPA answering 200 everywhere) status and size cannot tell
# these apart from the fallback page, but their content can.
PRIORITY_PATHS = (
    "ftp/",
    "backup/",
    "backups/",
    "uploads/",
    "files/",
    "logs/",
    "metrics",
    "actuator/prometheus",
    "server-status",
    ".git/HEAD",
)

# (pattern, type, title, severity, cwe, cvss): what the body proves.
CONTENT_SIGNATURES = (
    (
        re.compile(r"<title>\s*(?:index of /|listing directory /|directory listing for /)", re.I),
        "directory_listing",
        "Directory listing enabled",
        "medium",
        "CWE-548",
        5.3,
    ),
    (
        re.compile(r"^# HELP \w+ .*\n# TYPE \w+ (?:counter|gauge|histogram|summary|untyped)\b", re.M),
        "exposed_metrics",
        "Prometheus metrics exposed without authentication",
        "medium",
        "CWE-200",
        5.3,
    ),
    (
        re.compile(r"\Aref: refs/heads/[\w./-]+\s*\Z"),
        "information_disclosure",
        "Git repository exposed (.git/HEAD readable)",
        "critical",
        "CWE-527",
        9.0,
    ),
    (
        re.compile(r"<title>Apache Status</title>|Server uptime:", re.I),
        "information_disclosure",
        "Apache server-status exposed",
        "medium",
        "CWE-200",
        5.3,
    ),
)


class DirectoryScanner(BaseScanner):
    """High-performance directory brute-forcer with wordlist support."""

    def __init__(self, config, http_client):
        super().__init__(config, http_client)
        self.name = "DirectoryScanner"
        self.description = "Directory and file enumeration with wordlist support"
        self.version = "3.1.0"
        self.author = "Antigravity AI"
        self.capabilities = [
            "Wordlist-based enumeration",
            "Sensitive file discovery",
            "Concurrent scanning",
            "Response fingerprinting",
        ]

    async def scan(self, url: str, progress_callback: Callable | None = None) -> dict[str, Any]:
        """Perform directory discovery using wordlist."""
        logger.info(f"Starting directory enumeration for {url}")
        vulnerabilities = []
        found_paths = []

        # Ensure URL ends with / for correct joining
        if not url.endswith("/"):
            url += "/"

        try:
            self._update_progress(progress_callback, 5, "Loading directory wordlist")

            # Load from wordlist file - using new base_scanner method
            paths = self._load_wordlist("directories")[:200]  # Limit for reasonable scan time

            total = len(paths)
            self._update_progress(progress_callback, 10, f"Scanning {total} paths")

            # Baseline: many servers (SPAs, soft-404s) answer < 400 for ANY path.
            # Without this, every wordlist entry looks "found" and sensitive-named
            # ones become false positives. Probe a random path that cannot exist.
            baseline = await self._check_path(url, f"{uuid.uuid4().hex}-does-not-exist")
            catch_all = baseline is not None

            content_hits = await self._concurrent_task_runner(
                [self._probe_content(url, path) for path in PRIORITY_PATHS], concurrency_limit=10
            )
            for hit in content_hits:
                if isinstance(hit, Vulnerability):
                    vulnerabilities.append(hit)
            proven = {v.evidence.get("path") for v in vulnerabilities}

            # Prepare concurrent tasks
            tasks = []
            for path in paths:
                if path.strip("/") not in {p.strip("/") for p in proven}:
                    tasks.append(self._check_path(url, path))

            # Run concurrently with semaphore
            results = await self._concurrent_task_runner(tasks, concurrency_limit=15)

            # Process results
            suppressed = 0
            for res in results:
                if res and isinstance(res, dict):  # Filter out exceptions
                    if self._matches_baseline(res, baseline):
                        suppressed += 1  # indistinguishable from the catch-all response
                        continue
                    found_paths.append(res)
                    if self._is_vulnerability(res):
                        vulnerabilities.append(self._create_path_vulnerability(res))

            self._update_progress(progress_callback, 100, "completed")

            status = "Vulnerable" if vulnerabilities else "Clean"
            details = f"Discovered {len(found_paths)} accessible paths, {len(vulnerabilities)} sensitive."
            if catch_all:
                details += (
                    f" Note: target returns <400 for unknown paths (catch-all/soft-404); "
                    f"{suppressed} indistinguishable responses were suppressed to avoid false positives."
                )
            return self._format_result(
                status, details, vulnerabilities, {"found_paths": found_paths[:50]}
            )  # Limit evidence

        except Exception as e:
            logger.exception(f"Directory scan failed: {e}")
            return self._format_result("Error", f"Internal error: {e}", [])

    async def _check_path(self, base_url: str, path: str) -> dict | None:
        """Check a single path and return metadata if accessible."""
        target_url = urljoin(base_url, path.lstrip("/"))
        try:
            # Use HEAD first for efficiency
            response = await self.http_client.head(target_url)

            # Fallback to GET if HEAD fails
            if not response or response.status >= 400:
                if response and response.status in [403, 405]:  # Some servers block HEAD
                    response = await self.http_client.get(target_url)
                else:
                    return None

            if response and response.status < 400:
                return {
                    "path": path,
                    "url": str(response.url),
                    "status": response.status,
                    "size": response.content_length or 0,
                    "type": response.headers.get("Content-Type", "unknown"),
                }
        except Exception as e:
            logger.debug(f"Path check failed for {path}: {e}")

        return None

    async def _probe_content(self, base_url: str, path: str) -> Vulnerability | None:
        """GET a high-value path and report it only when the body proves what it is."""
        target_url = urljoin(base_url, path)
        try:
            response = await self.http_client.get(target_url, allow_redirects=False)
            if response is None or response.status != 200:
                return None
            body = (await response.text(errors="replace"))[:20000]
        except Exception as e:  # noqa: BLE001 - one path failing must not stop the scan
            logger.debug(f"Content probe failed for {path}: {e}")
            return None
        for pattern, vtype, title, severity, cwe, cvss in CONTENT_SIGNATURES:
            match = pattern.search(body)
            if match:
                return self._create_vulnerability(
                    title=f"{title}: /{path}",
                    description=f"GET /{path} returned 200 and its body shows: {match.group(0).strip()[:120]!r}.",
                    severity=severity,
                    type=vtype,
                    evidence={"path": path, "url": target_url, "status": 200, "match": match.group(0).strip()[:200]},
                    cwe_id=cwe,
                    cvss_score=cvss,
                    remediation=(
                        "Disable automatic directory indexes and put metrics, status pages and repository "
                        "metadata behind authentication or off the public host."
                    ),
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                )
        return None

    @staticmethod
    def _matches_baseline(res: dict, baseline: dict | None) -> bool:
        """True when a 'found' path is indistinguishable from the catch-all/soft-404
        baseline (same status, content-type, and near-identical size), so it is not
        really a distinct resource."""
        if not baseline:
            return False
        if res.get("status") != baseline.get("status"):
            return False
        if res.get("type") != baseline.get("type"):
            return False
        res_size = res.get("size") or 0
        base_size = baseline.get("size") or 0
        tolerance = max(64, int(base_size * 0.02))
        return abs(res_size - base_size) <= tolerance

    def _is_vulnerability(self, res: dict) -> bool:
        """Determine if a found path is a security risk."""
        path = res["path"].lower()

        # Critical secrets
        critical_patterns = [".env", ".git", ".svn", ".hg", ".sql", "wp-config", "database"]

        # Sensitive patterns
        sensitive_patterns = ["config", "setup", "install", ".bak", "backup", "old", "phpinfo"]

        # Admin patterns
        admin_patterns = ["admin", "administrator", "manager", "dashboard", "control"]

        # Check criticality
        if any(s in path for s in critical_patterns):
            return True

        # Check other patterns
        return bool(any(s in path for s in sensitive_patterns + admin_patterns))

    def _create_path_vulnerability(self, res: dict) -> Vulnerability:
        """Create a vulnerability report for a sensitive path."""
        path = res["path"].lower()

        # Determine severity
        if any(x in path for x in [".env", ".git", ".sql", "database", "wp-config"]):
            severity = "critical"
            cvss = 9.0
        elif any(x in path for x in ["config", "backup", ".bak"]):
            severity = "high"
            cvss = 7.5
        elif any(x in path for x in ["admin", "setup", "install"]):
            severity = "medium"
            cvss = 5.0
        else:
            severity = "low"
            cvss = 3.0

        return self._create_vulnerability(
            title=f"Sensitive Resource Exposed: {res['path']}",
            description=f"A potentially sensitive resource was found at {res['path']} with status {res['status']}. Size: {res['size']} bytes.",
            severity=severity,
            type="information_disclosure",
            evidence=res,
            cwe_id="CWE-200",
            cvss_score=cvss,
            remediation="Restrict access to this path using web server configuration (.htaccess, nginx.conf) or move it outside the web root. Remove if not needed.",
            references=["https://owasp.org/www-community/attacks/Forced_browsing"],
        )
