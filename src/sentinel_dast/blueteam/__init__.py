"""
SENTINEL Blue Team Module — Defensive security operations.

Features:
  - IOC Checker: IP/domain/hash lookup against threat intel feeds
  - Hardening Analyzer: HTTP headers, TLS, DNS security assessment
  - Incident Tracker: Finding-to-incident lifecycle management
  - Static Code, Secret & IaC Analyzer: Python AST taint, secrets, Dockerfile/K8s/Terraform + 3rd-party tools
  - Tamper-Evident Evidence Vault: SHA-256 content-addressed storage with secret redaction
"""

from .code_analyzer import (
    IaCSecurityAnalyzer,
    PythonTaintAnalyzer,
    SecretCodeAnalyzer,
    get_available_sast_tools,
    run_blueteam_code_audit,
)
from .detection_rules import generate_defensive_rules
from .evidence_vault import EvidenceVault, redact_secrets
from .hardening import HardeningAnalyzer
from .incident_tracker import IncidentTracker
from .ioc_checker import IOCChecker
from .kev_tracker import (
    BUILTIN_KEV_ADVISORIES,
    OWASP_2025_STANDARDS,
    fetch_live_cisa_kev,
    match_technologies_against_kev,
)
from .log_analyzer import analyze_access_logs

__all__ = [
    "IOCChecker",
    "HardeningAnalyzer",
    "IncidentTracker",
    "EvidenceVault",
    "redact_secrets",
    "PythonTaintAnalyzer",
    "SecretCodeAnalyzer",
    "IaCSecurityAnalyzer",
    "get_available_sast_tools",
    "run_blueteam_code_audit",
    "generate_defensive_rules",
    "analyze_access_logs",
    "BUILTIN_KEV_ADVISORIES",
    "OWASP_2025_STANDARDS",
    "fetch_live_cisa_kev",
    "match_technologies_against_kev",
]
