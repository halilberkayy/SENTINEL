"""
Blue Team Static Security, Secret, IaC, and 3rd-Party Ecosystem Analyzer.

Always available without a license as part of SENTINEL's defensive Blue Team suite:
  - Python AST intra-procedural taint tracker (SQLi, CMDi, Code Injection, Deserialization, Path Traversal, SSTI, SSRF)
  - High-entropy & pattern secret scanner (AWS, GitHub, Private Keys, API tokens)
  - Container & IaC security analyzer (Dockerfile, Kubernetes YAML, Terraform)
  - 3rd-party defensive CLI adapters: gitleaks, trufflehog, trivy, osv-scanner, pip-audit, grype, checkov, semgrep
"""

from __future__ import annotations

import ast
import json
import logging
import math
import re
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache"}


@dataclass
class StaticFinding:
    """Normalized Blue Team static/supply-chain finding."""

    tool: str
    title: str
    category: str
    severity: str  # critical, high, medium, low, info
    cwe_id: str
    file_path: str
    line: int = 1
    description: str = ""
    remediation: str = ""
    confidence: float = 0.85
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "cwe_id": self.cwe_id,
            "file_path": self.file_path,
            "line": self.line,
            "description": self.description,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


def _iter_files(target_dir: Path, extensions: set[str] | None = None, names: set[str] | None = None) -> list[Path]:
    matched: list[Path] = []
    for path in sorted(target_dir.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        if (extensions and path.suffix.lower() in extensions) or (names and path.name in names):
            matched.append(path)
    return matched


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ── 1. Python AST Taint Analyzer ─────────────────────────────────────


class PythonTaintAnalyzer:
    """Intra-procedural Python AST taint tracker mapping untrusted sources to dangerous sinks."""

    _TAINT_SOURCES_ATTR = {"args", "form", "json", "values", "headers", "cookies", "files", "data", "environ", "argv"}
    _TAINT_SOURCE_CALLS = {"input", "getenv"}

    _SINKS: dict[str, tuple[str, str, str, str, str]] = {
        "execute": (
            "SQL_INJECTION",
            "CWE-89",
            "high",
            "Tainted input reaches SQL execute() sink without parameterization.",
            "Use parameterized queries / prepared statements instead of string interpolation.",
        ),
        "executemany": (
            "SQL_INJECTION",
            "CWE-89",
            "high",
            "Tainted input reaches SQL executemany() sink.",
            "Pass query parameters separately from the SQL template.",
        ),
        "system": (
            "COMMAND_INJECTION",
            "CWE-78",
            "critical",
            "Tainted input flows into os.system() shell execution.",
            "Replace os.system() with subprocess.run([...], shell=False) and strict input allowlisting.",
        ),
        "popen": (
            "COMMAND_INJECTION",
            "CWE-78",
            "critical",
            "Tainted input flows into os.popen() shell execution.",
            "Avoid os.popen(); use subprocess.run() with an explicit argument list.",
        ),
        "run": (
            "COMMAND_INJECTION",
            "CWE-78",
            "high",
            "Tainted input flows into subprocess.run().",
            "Ensure shell=False and validate arguments against a strict allowlist.",
        ),
        "Popen": (
            "COMMAND_INJECTION",
            "CWE-78",
            "high",
            "Tainted input flows into subprocess.Popen().",
            "Ensure shell=False and validate arguments against a strict allowlist.",
        ),
        "call": (
            "COMMAND_INJECTION",
            "CWE-78",
            "high",
            "Tainted input flows into subprocess.call().",
            "Ensure shell=False and validate arguments against a strict allowlist.",
        ),
        "eval": (
            "CODE_INJECTION",
            "CWE-95",
            "critical",
            "Tainted input flows into Python eval().",
            "Never pass untrusted input to eval(); use ast.literal_eval() or a safe parser.",
        ),
        "exec": (
            "CODE_INJECTION",
            "CWE-95",
            "critical",
            "Tainted input flows into Python exec().",
            "Remove dynamic exec() on untrusted input.",
        ),
        "loads": (
            "UNSAFE_DESERIALIZATION",
            "CWE-502",
            "high",
            "Tainted input reaches unsafe deserialization sink.",
            "Use JSON or a safe schema-validated format instead of pickle/marshal/unsafe YAML.",
        ),
        "load": (
            "UNSAFE_DESERIALIZATION",
            "CWE-502",
            "high",
            "Tainted input reaches unsafe load() deserialization.",
            "Use yaml.safe_load() or JSON instead of unsafe loaders.",
        ),
        "open": (
            "PATH_TRAVERSAL",
            "CWE-22",
            "high",
            "Tainted input flows into file open() path argument.",
            "Resolve the canonical path and verify it stays within an allowed base directory.",
        ),
        "render_template_string": (
            "SSTI",
            "CWE-1336",
            "high",
            "Tainted input rendered via render_template_string().",
            "Use static template files with auto-escaping instead of rendering user-controlled template strings.",
        ),
        "redirect": (
            "OPEN_REDIRECT",
            "CWE-601",
            "medium",
            "Tainted URL flows into redirect() response.",
            "Restrict redirects to relative paths or a strict allowlist of trusted hosts.",
        ),
        "get": (
            "SSRF",
            "CWE-918",
            "high",
            "Tainted URL flows into outbound HTTP client get().",
            "Validate destination host/IP against an allowlist and block private/metadata IP ranges.",
        ),
        "post": (
            "SSRF",
            "CWE-918",
            "high",
            "Tainted URL flows into outbound HTTP client post().",
            "Validate destination host/IP against an allowlist and block private/metadata IP ranges.",
        ),
    }

    @classmethod
    def analyze(cls, target_dir: Path) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        for path in _iter_files(target_dir, extensions={".py"}):
            rel = str(path.relative_to(target_dir))
            try:
                source = path.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError):
                continue
            lines = source.splitlines()
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    findings.extend(cls._analyze_function(node, rel, lines))
        return findings

    @classmethod
    def _expr_tainted(cls, expr: ast.AST, tainted: dict[str, str]) -> str | None:
        if isinstance(expr, ast.Name):
            return tainted.get(expr.id)
        if isinstance(expr, ast.Attribute):
            if expr.attr in cls._TAINT_SOURCES_ATTR:
                return ast.unparse(expr)
            return cls._expr_tainted(expr.value, tainted)
        if isinstance(expr, ast.Subscript):
            return cls._expr_tainted(expr.value, tainted)
        if isinstance(expr, ast.Call):
            fn = cls._call_name(expr)
            if fn in cls._TAINT_SOURCE_CALLS:
                return f"{fn}()"
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in {"get", "strip", "lower", "format"}:
                base_trace = cls._expr_tainted(expr.func.value, tainted)
                if base_trace:
                    return base_trace
            for arg in expr.args:
                arg_trace = cls._expr_tainted(arg, tainted)
                if arg_trace:
                    return arg_trace
        if isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                if isinstance(val, ast.FormattedValue):
                    t = cls._expr_tainted(val.value, tainted)
                    if t:
                        return t
        if isinstance(expr, ast.BinOp):
            return cls._expr_tainted(expr.left, tainted) or cls._expr_tainted(expr.right, tainted)
        return None

    @staticmethod
    def _call_name(call: ast.Call) -> str:
        if isinstance(call.func, ast.Name):
            return call.func.id
        if isinstance(call.func, ast.Attribute):
            return call.func.attr
        return ""

    @staticmethod
    def _call_qualifier(call: ast.Call) -> str:
        if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            return call.func.value.id
        return ""

    @classmethod
    def _analyze_function(
        cls, fn_node: ast.FunctionDef | ast.AsyncFunctionDef, rel_path: str, lines: list[str]
    ) -> list[StaticFinding]:
        results: list[StaticFinding] = []
        tainted: dict[str, str] = {}
        ignored_params = {"self", "cls", "conn", "db", "session"}
        for param in fn_node.args.args:
            if param.arg not in ignored_params:
                tainted[param.arg] = f"param:{param.arg}"

        for stmt in ast.walk(fn_node):
            if isinstance(stmt, ast.Assign):
                trace = cls._expr_tainted(stmt.value, tainted)
                if trace:
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            tainted[target.id] = f"{trace} -> {target.id}(L{stmt.lineno})"
            elif isinstance(stmt, ast.Call):
                cname = cls._call_name(stmt)
                qual = cls._call_qualifier(stmt)
                if cname not in cls._SINKS:
                    continue
                if cname in {"get", "post"} and qual not in {"requests", "httpx", "urllib"}:
                    continue
                if cname == "loads" and qual not in {"pickle", "yaml", "marshal", "jsonpickle"}:
                    continue
                if cname == "load" and qual not in {"pickle", "yaml"}:
                    continue
                if cname == "load" and qual == "yaml":
                    if any(kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value) for kw in stmt.keywords):
                        continue
                if cname == "execute" and len(stmt.args) >= 2 and isinstance(stmt.args[0], ast.Constant):
                    continue

                trace = None
                for arg in stmt.args:
                    trace = cls._expr_tainted(arg, tainted)
                    if trace:
                        break
                if not trace:
                    for kw in stmt.keywords:
                        trace = cls._expr_tainted(kw.value, tainted)
                        if trace:
                            break
                if not trace:
                    continue

                cat, cwe, sev, desc, rem = cls._SINKS[cname]
                snippet = lines[stmt.lineno - 1].strip() if 1 <= stmt.lineno <= len(lines) else ast.unparse(stmt)
                results.append(
                    StaticFinding(
                        tool="sentinel-python-taint",
                        title=f"{cat.replace('_', ' ').title()} via {qual + '.' if qual else ''}{cname}()",
                        category=cat,
                        severity=sev,
                        cwe_id=cwe,
                        file_path=rel_path,
                        line=stmt.lineno,
                        description=desc,
                        remediation=rem,
                        confidence=0.86,
                        evidence={"taint_flow": trace, "code": snippet[:200], "function": fn_node.name},
                    )
                )
        return results


# ── 2. High-Entropy & Pattern Secret Scanner ─────────────────────────


class SecretCodeAnalyzer:
    """Scans source files for hardcoded credentials, private keys, and high-entropy secrets."""

    _PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
        ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
        ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"), "critical"),
        ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
        ("Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b"), "high"),
        ("Slack Token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,48}\b"), "high"),
        ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high"),
    ]
    _ASSIGN_RE = re.compile(
        r"""(?i)(?:api_key|secret_key|password|passwd|auth_token|access_token)\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{20,})['"]"""
    )
    _PLACEHOLDERS = ("example", "placeholder", "changeme", "your_", "dummy", "sample", "xxxx", "test_key")

    @classmethod
    def analyze(cls, target_dir: Path) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".yml", ".yaml", ".json", ".toml", ".sh", ".tf"}
        for path in _iter_files(target_dir, extensions=exts):
            rel = str(path.relative_to(target_dir))
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(content.splitlines(), start=1):
                for label, pattern, severity in cls._PATTERNS:
                    m = pattern.search(line)
                    if m:
                        matched_val = m.group(0)
                        if any(p in matched_val.lower() for p in cls._PLACEHOLDERS):
                            continue
                        findings.append(
                            StaticFinding(
                                tool="sentinel-secret-scanner",
                                title=f"Hardcoded Secret Detected: {label}",
                                category="SECRET_EXPOSURE",
                                severity=severity,
                                cwe_id="CWE-798",
                                file_path=rel,
                                line=lineno,
                                description=f"{label} found in {rel}:{lineno}.",
                                remediation="Rotate the exposed credential immediately and move it to a secrets manager or environment variable.",
                                confidence=0.92,
                                evidence={"pattern": label, "redacted_preview": matched_val[:6] + "***"},
                            )
                        )

                for m in cls._ASSIGN_RE.finditer(line):
                    candidate = m.group(1)
                    if any(p in candidate.lower() for p in cls._PLACEHOLDERS):
                        continue
                    if _shannon_entropy(candidate) >= 3.8:
                        findings.append(
                            StaticFinding(
                                tool="sentinel-secret-scanner",
                                title="High-Entropy Hardcoded Credential Assignment",
                                category="SECRET_EXPOSURE",
                                severity="high",
                                cwe_id="CWE-798",
                                file_path=rel,
                                line=lineno,
                                description=f"High-entropy credential literal (entropy={_shannon_entropy(candidate):.2f}) detected in {rel}:{lineno}.",
                                remediation="Remove hardcoded secrets from source code and inject via runtime secrets.",
                                confidence=0.82,
                                evidence={
                                    "redacted_preview": candidate[:4] + "***",
                                    "entropy": round(_shannon_entropy(candidate), 2),
                                },
                            )
                        )
        return findings


# ── 3. Container & IaC Security Analyzer ─────────────────────────────


class IaCSecurityAnalyzer:
    """Deterministic Dockerfile, Kubernetes YAML, and Terraform security posture analyzer."""

    @classmethod
    def analyze(cls, target_dir: Path) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        # Dockerfiles
        for path in _iter_files(target_dir, names={"Dockerfile", "Dockerfile.dev", "Dockerfile.prod"}):
            rel = str(path.relative_to(target_dir))
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            has_user = any(ln.strip().upper().startswith("USER ") and "ROOT" not in ln.upper() for ln in lines)
            if not has_user:
                findings.append(
                    StaticFinding(
                        tool="sentinel-iac-analyzer",
                        title="Dockerfile Runs as Root User (No Non-Root USER)",
                        category="IAC_MISCONFIG",
                        severity="medium",
                        cwe_id="CWE-250",
                        file_path=rel,
                        line=1,
                        description=f"{rel} does not specify a non-root USER instruction.",
                        remediation="Add a dedicated non-root user and switch to it with 'USER appuser'.",
                        confidence=0.9,
                        evidence={"file": rel},
                    )
                )
            for idx, ln in enumerate(lines, start=1):
                stripped = ln.strip()
                if stripped.upper().startswith("FROM ") and ":latest" in stripped.lower():
                    findings.append(
                        StaticFinding(
                            tool="sentinel-iac-analyzer",
                            title="Unpinned Container Base Image (:latest)",
                            category="IAC_MISCONFIG",
                            severity="low",
                            cwe_id="CWE-829",
                            file_path=rel,
                            line=idx,
                            description=f"Base image uses mutable ':latest' tag: {stripped}",
                            remediation="Pin base images to an explicit version or SHA-256 digest.",
                            confidence=0.92,
                            evidence={"line": stripped},
                        )
                    )
                if re.search(r"curl\s+.*\|\s*(?:ba)?sh", stripped, re.IGNORECASE):
                    findings.append(
                        StaticFinding(
                            tool="sentinel-iac-analyzer",
                            title="Unsafe Remote Pipe-to-Shell in Dockerfile",
                            category="SUPPLY_CHAIN",
                            severity="high",
                            cwe_id="CWE-494",
                            file_path=rel,
                            line=idx,
                            description=f"Downloads and executes remote script without checksum verification: {stripped[:120]}",
                            remediation="Download artifacts, verify SHA-256 checksums, and install pinned packages.",
                            confidence=0.9,
                            evidence={"line": stripped[:160]},
                        )
                    )

        # Kubernetes / YAML & Terraform
        for path in _iter_files(target_dir, extensions={".yml", ".yaml", ".tf"}):
            rel = str(path.relative_to(target_dir))
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lines, start=1):
                low = ln.lower()
                if "privileged: true" in low:
                    findings.append(
                        StaticFinding(
                            tool="sentinel-iac-analyzer",
                            title="Privileged Container Enabled in Manifest",
                            category="IAC_MISCONFIG",
                            severity="high",
                            cwe_id="CWE-250",
                            file_path=rel,
                            line=idx,
                            description="Container configured with privileged: true, granting host-level access.",
                            remediation="Set securityContext.privileged: false and drop unnecessary Linux capabilities.",
                            confidence=0.93,
                            evidence={"line": ln.strip()[:160]},
                        )
                    )
                if "hostnetwork: true" in low:
                    findings.append(
                        StaticFinding(
                            tool="sentinel-iac-analyzer",
                            title="Host Network Namespace Shared (hostNetwork: true)",
                            category="IAC_MISCONFIG",
                            severity="medium",
                            cwe_id="CWE-250",
                            file_path=rel,
                            line=idx,
                            description="Pod shares the node's host network namespace.",
                            remediation="Disable hostNetwork unless strictly required for CNI/network daemons.",
                            confidence=0.9,
                            evidence={"line": ln.strip()[:160]},
                        )
                    )
                if (
                    path.suffix == ".tf"
                    and "0.0.0.0/0" in ln
                    and ("ingress" in "\n".join(lines[max(0, idx - 8) : idx]).lower())
                ):
                    findings.append(
                        StaticFinding(
                            tool="sentinel-iac-analyzer",
                            title="Unrestricted Terraform Security Group Ingress (0.0.0.0/0)",
                            category="IAC_MISCONFIG",
                            severity="high",
                            cwe_id="CWE-284",
                            file_path=rel,
                            line=idx,
                            description="Ingress rule allows traffic from 0.0.0.0/0.",
                            remediation="Restrict CIDR blocks to trusted corporate or VPC subnets.",
                            confidence=0.85,
                            evidence={"line": ln.strip()[:160]},
                        )
                    )
        return findings


# ── 4. 3rd-Party Blue Team Ecosystem Adapters ────────────────────────

BLUETEAM_ECOSYSTEM_TOOLS = (
    "gitleaks",
    "trufflehog",
    "trivy",
    "osv-scanner",
    "pip-audit",
    "grype",
    "checkov",
    "semgrep",
)


def get_available_sast_tools() -> dict[str, bool]:
    """Check which 3rd-party Blue Team SAST/SCA/Secret/IaC binaries are installed."""
    return {tool: shutil.which(tool) is not None for tool in BLUETEAM_ECOSYSTEM_TOOLS}


def parse_trivy_json(raw_json: str) -> list[StaticFinding]:
    if not raw_json.strip().startswith("{"):
        return []
    data = json.loads(raw_json)
    out: list[StaticFinding] = []
    for res in data.get("Results", []):
        target = str(res.get("Target") or "unknown")
        for v in res.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID") or "CVE")
            pkg = str(v.get("PkgName") or "package")
            sev = str(v.get("Severity") or "medium").lower()
            out.append(
                StaticFinding(
                    tool="trivy",
                    title=f"{vid} in {pkg} ({v.get('InstalledVersion', '')})",
                    category="VULNERABLE_DEPENDENCY",
                    severity=sev if sev in {"critical", "high", "medium", "low"} else "medium",
                    cwe_id="CWE-1395",
                    file_path=target,
                    description=str(v.get("Title") or v.get("Description") or vid)[:400],
                    remediation=f"Upgrade {pkg} to {v.get('FixedVersion', 'latest patched version')}.",
                    confidence=0.9,
                    evidence={"pkg": pkg, "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion")},
                )
            )
    return out


def parse_gitleaks_json(raw_json: str) -> list[StaticFinding]:
    if not raw_json.strip().startswith("["):
        return []
    items = json.loads(raw_json)
    out: list[StaticFinding] = []
    for item in items:
        rule_id = str(item.get("RuleID") or "gitleaks-secret")
        fpath = str(item.get("File") or "unknown")
        ln = int(item.get("StartLine") or 1)
        out.append(
            StaticFinding(
                tool="gitleaks",
                title=f"Gitleaks Secret ({rule_id})",
                category="SECRET_EXPOSURE",
                severity="high",
                cwe_id="CWE-798",
                file_path=fpath,
                line=ln,
                description=str(item.get("Description") or f"Gitleaks rule {rule_id} matched."),
                remediation="Revoke the exposed secret and remove it from repository history.",
                confidence=0.9,
                evidence={"rule": rule_id, "file": fpath, "line": ln},
            )
        )
    return out


def run_blueteam_code_audit(target_path: str | Path, run_external_tools: bool = False) -> dict[str, Any]:
    """
    Run deterministic Blue Team static analysis (Python AST taint + secrets + IaC)
    and optionally invoke installed 3rd-party defensive tools (trivy, gitleaks).
    """
    target_dir = Path(target_path).resolve()
    if not target_dir.is_dir():
        raise ValueError(f"Directory does not exist: {target_path}")

    findings: list[StaticFinding] = []
    findings.extend(PythonTaintAnalyzer.analyze(target_dir))
    findings.extend(SecretCodeAnalyzer.analyze(target_dir))
    findings.extend(IaCSecurityAnalyzer.analyze(target_dir))

    tools_executed = ["sentinel-python-taint", "sentinel-secret-scanner", "sentinel-iac-analyzer"]

    if run_external_tools:
        if shutil.which("trivy"):
            try:
                proc = subprocess.run(  # noqa: S603
                    [shutil.which("trivy") or "trivy", "fs", "--format", "json", "--quiet", str(target_dir)],
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                findings.extend(parse_trivy_json(proc.stdout))
                tools_executed.append("trivy")
            except Exception as exc:
                logger.warning("Trivy execution failed: %s", exc)

        if shutil.which("gitleaks"):
            try:
                proc = subprocess.run(  # noqa: S603
                    [
                        shutil.which("gitleaks") or "gitleaks",
                        "detect",
                        "--source",
                        str(target_dir),
                        "--report-format",
                        "json",
                        "--report-path",
                        "-",
                        "--no-git",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                findings.extend(parse_gitleaks_json(proc.stdout))
                tools_executed.append("gitleaks")
            except Exception as exc:
                logger.warning("Gitleaks execution failed: %s", exc)

    severity_counts = Counter(f.severity for f in findings)
    return {
        "target": str(target_dir),
        "tools_executed": tools_executed,
        "available_ecosystem_tools": get_available_sast_tools(),
        "total_findings": len(findings),
        "severity_counts": {
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "info": severity_counts.get("info", 0),
        },
        "findings": [f.to_dict() for f in findings],
    }
