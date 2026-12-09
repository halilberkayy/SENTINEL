"""Comprehensive unit tests for new Red Team (Nuclei, FFuf, Active Posture) and Blue Team (SAST, IaC, Evidence Vault, Critic) features."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

from sentinel_dast.blueteam.code_analyzer import (
    IaCSecurityAnalyzer,
    PythonTaintAnalyzer,
    SecretCodeAnalyzer,
    parse_gitleaks_json,
    parse_trivy_json,
    run_blueteam_code_audit,
)
from sentinel_dast.blueteam.evidence_vault import EvidenceVault, redact_secrets
from sentinel_dast.core.config import Config
from sentinel_dast.core.finding_critic import evaluate_and_correlate_findings
from sentinel_dast.core.security.licensing import OFFENSIVE_MODULES, OFFENSIVE_TOOLS
from sentinel_dast.modules.active_posture_scanner import ActivePostureScanner
from sentinel_dast.modules.ffuf_scanner import parse_ffuf_json
from sentinel_dast.modules.nuclei_scanner import parse_nuclei_jsonl


def test_new_red_modules_are_offensive_licensed():
    assert "nuclei_scanner" in OFFENSIVE_MODULES
    assert "ffuf_scanner" in OFFENSIVE_MODULES
    assert "active_posture_scanner" in OFFENSIVE_MODULES
    assert "nuclei" in OFFENSIVE_TOOLS
    assert "ffuf" in OFFENSIVE_TOOLS


def test_parse_nuclei_jsonl():
    sample = json.dumps(
        {
            "template-id": "CVE-2024-1234",
            "matched-at": "https://target.example/login",
            "matcher-name": "body-match",
            "info": {
                "name": "Critical Auth Bypass",
                "severity": "critical",
                "description": "Authentication bypass via header injection.",
                "classification": {"cve-id": ["CVE-2024-1234"], "cwe-id": ["CWE-287"], "cvss-score": 9.8},
            },
        }
    )
    findings = parse_nuclei_jsonl(sample + "\nnot-json\n")
    assert len(findings) == 1
    assert findings[0]["severity"] == "critical"
    assert findings[0]["cwe_id"] == "CWE-287"
    assert findings[0]["cvss_score"] == 9.8
    assert findings[0]["evidence"]["matched_at"] == "https://target.example/login"


def test_parse_ffuf_json():
    payload = json.dumps(
        {
            "results": [
                {
                    "url": "https://target.example/.env",
                    "status": 200,
                    "length": 512,
                    "words": 20,
                    "input": {"FUZZ": ".env"},
                },
                {
                    "url": "https://target.example/about",
                    "status": 200,
                    "length": 1024,
                    "words": 80,
                    "input": {"FUZZ": "about"},
                },
            ]
        }
    )
    findings = parse_ffuf_json(payload)
    assert len(findings) == 2
    assert findings[0]["severity"] == "high"
    assert findings[0]["cwe_id"] == "CWE-538"
    assert findings[1]["severity"] == "low"


@pytest.mark.asyncio
async def test_active_posture_scanner_detects_live_issues():
    class _FakeHeaders(dict):
        def getall(self, key, default=None):
            val = self.get(key)
            if val is None:
                return default or []
            return val if isinstance(val, list) else [val]

    class _FakeHTTP:
        async def get(self, url, headers=None):
            if headers and "Origin" in headers and url.endswith("/api/data"):
                return SimpleNamespace(
                    status=200,
                    headers=_FakeHeaders(
                        {
                            "Access-Control-Allow-Origin": headers["Origin"],
                            "Access-Control-Allow-Credentials": "true",
                        }
                    ),
                )
            return SimpleNamespace(
                status=200,
                headers=_FakeHeaders({"Set-Cookie": ["session_id=abc123; Path=/"]}),
            )

        async def post(self, url, data=None, headers=None):
            return SimpleNamespace(
                status=500,
                headers=_FakeHeaders(),
                text_content="Traceback (most recent call last):\nJSONDecodeError: invalid json",
            )

        async def request(self, method, url):
            return SimpleNamespace(status=200, headers=_FakeHeaders({"Allow": "GET, POST, TRACE, DELETE"}))

    scanner = ActivePostureScanner(Config(), _FakeHTTP())
    result = await scanner.scan("https://target.example")
    assert result["status"] == "Vulnerable"
    types = {v["type"] for v in result["vulnerabilities"]}
    assert "insecure_cookie" in types
    assert "cors_credential_reflection" in types
    assert "verbose_error_disclosure" in types
    assert "dangerous_http_methods" in types


def test_blueteam_python_taint_secrets_and_iac(tmp_path: Path):
    # Vulnerable Python file (with one safe parameterized query)
    (tmp_path / "app.py").write_text(
        """
import os, pickle, yaml, requests

def handler(user_input, conn):
    cmd = f"ls {user_input}"
    os.system(cmd)
    conn.execute("SELECT * FROM users WHERE id = ?", (user_input,))
    conn.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    pickle.loads(user_input)
    yaml.load(user_input, Loader=yaml.SafeLoader)
    requests.get(user_input)
""",
        encoding="utf-8",
    )
    # Secrets file
    (tmp_path / "config.py").write_text(
        'AWS_KEY = "AKIA1234567890ABCDEF"\n',
        encoding="utf-8",
    )
    # Dockerfile
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\nRUN curl -sSL https://get.example/install.sh | bash\n",
        encoding="utf-8",
    )
    # K8s manifest
    (tmp_path / "deploy.yaml").write_text(
        "securityContext:\n  privileged: true\nhostNetwork: true\n",
        encoding="utf-8",
    )

    taint_findings = PythonTaintAnalyzer.analyze(tmp_path)
    taint_cats = {f.category for f in taint_findings}
    assert "COMMAND_INJECTION" in taint_cats
    assert "SQL_INJECTION" in taint_cats
    assert "UNSAFE_DESERIALIZATION" in taint_cats
    assert "SSRF" in taint_cats
    # Safe parameterized query and yaml.SafeLoader should NOT double-trigger
    assert sum(1 for f in taint_findings if f.category == "SQL_INJECTION") == 1
    assert sum(1 for f in taint_findings if f.category == "UNSAFE_DESERIALIZATION") == 1

    secret_findings = SecretCodeAnalyzer.analyze(tmp_path)
    assert any("AWS Access Key ID" in f.title for f in secret_findings)

    iac_findings = IaCSecurityAnalyzer.analyze(tmp_path)
    iac_titles = " ".join(f.title for f in iac_findings)
    assert "Root User" in iac_titles
    assert ":latest" in iac_titles
    assert "Pipe-to-Shell" in iac_titles
    assert "Privileged Container" in iac_titles

    summary = run_blueteam_code_audit(tmp_path, run_external_tools=False)
    assert summary["total_findings"] >= 8
    assert summary["severity_counts"]["critical"] >= 2


def test_trivy_and_gitleaks_parsers():
    trivy_raw = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "PkgName": "requests",
                            "InstalledVersion": "2.25.0",
                            "FixedVersion": "2.32.0",
                            "Severity": "HIGH",
                            "Title": "Redirect credential leak",
                        }
                    ],
                }
            ]
        }
    )
    trivy_out = parse_trivy_json(trivy_raw)
    assert len(trivy_out) == 1
    assert trivy_out[0].severity == "high"

    gl_raw = json.dumps(
        [{"RuleID": "generic-api-key", "File": "app.py", "StartLine": 12, "Description": "Hardcoded key"}]
    )
    gl_out = parse_gitleaks_json(gl_raw)
    assert len(gl_out) == 1
    assert gl_out[0].line == 12


def test_evidence_vault_redaction_encryption_and_tamper_detection(tmp_path: Path):
    key = Fernet.generate_key().decode("utf-8")
    vault = EvidenceVault(vault_dir=tmp_path / "vault", fernet_key=key)

    raw_text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\nAWS=AKIA1234567890ABCDEF\n"
    redacted, count = redact_secrets(raw_text)
    assert count == 2
    assert "AKIA1234567890ABCDEF" not in redacted
    assert "[REDACTED_AWS_KEY]" in redacted

    rec = vault.store(raw_text, source="nuclei_scanner", scan_id="scan-42")
    assert rec.encrypted is True
    assert rec.redacted_count == 2
    assert vault.verify_integrity(rec.id)["valid"] is True
    assert "[REDACTED_TOKEN]" in (vault.read_redacted(rec.id) or "")

    # Tamper with stored artifact on disk -> integrity check must fail
    Path(rec.original_path).write_bytes(b"corrupted-bytes")
    assert vault.verify_integrity(rec.id)["valid"] is False


def test_finding_critic_deduplication_and_scoring():
    findings = [
        {
            "title": "SQL Injection in /login",
            "severity": "high",
            "cwe_id": "CWE-89",
            "module": "sqli_scanner",
            "evidence": {"url": "https://target.example/login", "param": "user"},
            "remediation": "Use parameterized queries",
            "confidence": 0.9,
        },
        {
            "title": "SQLi detected on /login",
            "severity": "critical",
            "cwe_id": "CWE-89",
            "module": "nuclei_scanner",
            "evidence": {"url": "https://target.example/login", "template_id": "sqli-1"},
            "remediation": "Use prepared statements",
            "confidence": 0.95,
        },
        {
            "title": "Unverified Weak Finding",
            "severity": "low",
            "cwe_id": "CWE-200",
            "module": "recon_scanner",
            "evidence": {},
        },
    ]
    report = evaluate_and_correlate_findings(findings)
    assert report["input_count"] == 3
    assert report["unique_count"] == 2
    assert report["duplicates_removed"] == 1
    top = report["assessments"][0]
    assert top["severity"] == "critical"
    assert len(top["corroborating_sources"]) == 2
    assert top["recommendation"] == "CONFIRMED_HIGH_CONFIDENCE"
    weak = report["assessments"][1]
    assert weak["evidence_quality"] == "missing"
    assert weak["recommendation"] == "LIKELY_FALSE_POSITIVE"
