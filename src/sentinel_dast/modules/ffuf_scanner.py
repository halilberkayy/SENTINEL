"""
FFuf Integration Module — High-speed web content and parameter fuzzing via ffuf.

Licensed offensive module: executes ffuf with auto-calibration (-ac) to suppress
soft-404 false positives and parses JSON discovery results.
"""

from __future__ import annotations

import json
import logging
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)

_SENSITIVE_KEYWORDS = (
    ".env",
    ".git",
    "backup",
    "admin",
    "config",
    "swagger",
    "graphql",
    "phpinfo",
    "debug",
    "actuator",
    "secret",
    "dump",
    "sql",
)


def parse_ffuf_json(raw_json: str) -> list[dict[str, Any]]:
    """Parse ffuf JSON output file contents into structured findings."""
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []

    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        found_url = str(item.get("url") or "")
        status_code = int(item.get("status") or 0)
        length = int(item.get("length") or 0)
        words = int(item.get("words") or 0)
        fuzz_input = item.get("input", {})
        keyword = str(fuzz_input.get("FUZZ", "")) if isinstance(fuzz_input, dict) else ""

        low_url = found_url.lower()
        is_sensitive = any(k in low_url for k in _SENSITIVE_KEYWORDS)
        severity = "high" if is_sensitive and status_code == 200 else ("medium" if is_sensitive else "low")

        findings.append(
            {
                "title": f"FFuf Discovered Endpoint: /{keyword} (HTTP {status_code})",
                "description": (
                    f"Active fuzzing discovered reachable path '{found_url}' "
                    f"(HTTP {status_code}, {length} bytes, {words} words)."
                ),
                "severity": severity,
                "type": "ffuf_content_discovery",
                "cwe_id": "CWE-538" if is_sensitive else "CWE-200",
                "remediation": "Restrict access to administrative, backup, or sensitive endpoints and disable directory listing.",
                "evidence": {
                    "url": found_url,
                    "status": status_code,
                    "bytes": length,
                    "words": words,
                    "keyword": keyword,
                },
            }
        )
    return findings


class FFufScanner(BaseScanner):
    """High-speed active content/endpoint fuzzer powered by ffuf."""

    def __init__(self, config: Any, http_client: Any) -> None:
        super().__init__(config, http_client)
        self.name = "FFufScanner"
        self.description = "High-speed active web fuzzing and content discovery via ffuf with auto-calibration"
        self.version = "1.0.0"
        self.author = "SENTINEL Team"
        self.capabilities = [
            "Auto-Calibrated Content Discovery",
            "Sensitive Endpoint Detection",
            "Hidden Backup & Admin Path Fuzzing",
            "Structured JSON Output Parsing",
        ]

    @staticmethod
    def _find_wordlist() -> str | None:
        candidates = [
            Path("wordlists/common.txt"),
            Path("wordlists/directories.txt"),
            Path("wordlists/api_endpoints.txt"),
            Path("/usr/share/wordlists/dirb/common.txt"),
            Path("/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        return None

    async def scan(
        self,
        url: str,
        progress_callback: Callable | None = None,
        wordlist: str | None = None,
        threads: int = 20,
    ) -> dict[str, Any]:
        """Run ffuf against target URL with auto-calibration enabled."""
        from ..utils.command_runner import ExternalCommandRunner

        parsed = urlparse(url)
        if not parsed.scheme:
            url = f"https://{url}"

        base_url = url.rstrip("/")
        fuzz_url = base_url if "FUZZ" in base_url else f"{base_url}/FUZZ"

        runner = ExternalCommandRunner(timeout=300)
        if not runner.check_tool_available("ffuf"):
            return self._format_result(
                "Skipped",
                "ffuf is not installed. Install with: brew install ffuf or go install github.com/ffuf/ffuf/v2@latest",
                [],
            )

        wl = wordlist or self._find_wordlist()
        if not wl or not Path(wl).is_file():
            return self._format_result("Error", "No wordlist available for ffuf scanning.", [])

        self._update_progress(progress_callback, 10, "Starting ffuf auto-calibrated fuzzing")

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out_path = Path(tmp.name)

        try:
            args = [
                "-u",
                fuzz_url,
                "-w",
                wl,
                "-t",
                str(max(1, min(threads, 50))),
                "-ac",
                "-s",
                "-mc",
                "200,201,204,301,302,307,401,403",
                "-of",
                "json",
                "-o",
                str(out_path),
            ]
            result = await runner.run_tool("ffuf", args)
            if not result.tool_available:
                return self._format_result("Skipped", "ffuf not available", [])

            raw_json = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
            parsed_findings = parse_ffuf_json(raw_json)
            vulnerabilities = [
                self._create_vulnerability(
                    title=f["title"],
                    description=f["description"],
                    severity=f["severity"],
                    type=f["type"],
                    evidence=f["evidence"],
                    remediation=f["remediation"],
                    cwe_id=f["cwe_id"],
                )
                for f in parsed_findings
            ]

            self._update_progress(progress_callback, 100, "completed")
            status = "Vulnerable" if vulnerabilities else "Clean"
            return self._format_result(
                status,
                f"FFuf discovered {len(vulnerabilities)} path(s)",
                vulnerabilities,
                evidence={"target": fuzz_url, "wordlist": wl, "count": len(vulnerabilities)},
            )
        except Exception as exc:
            logger.error("FFuf scan failed on %s: %s", url, exc)
            return self._format_result("Error", f"FFuf execution error: {exc}", [])
        finally:
            if out_path.exists():
                out_path.unlink(missing_ok=True)
