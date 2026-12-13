"""
Blue Team API endpoints — IOC lookup, hardening analysis, incident tracking.
"""

import os
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from sentinel_dast.blueteam.code_analyzer import get_available_sast_tools, run_blueteam_code_audit
from sentinel_dast.blueteam.detection_rules import generate_defensive_rules
from sentinel_dast.blueteam.evidence_vault import EvidenceVault
from sentinel_dast.blueteam.hardening import HardeningAnalyzer
from sentinel_dast.blueteam.incident_tracker import IncidentTracker
from sentinel_dast.blueteam.ioc_checker import IOCChecker
from sentinel_dast.blueteam.kev_tracker import (
    BUILTIN_KEV_ADVISORIES,
    OWASP_2025_STANDARDS,
    fetch_live_cisa_kev,
    match_technologies_against_kev,
)
from sentinel_dast.blueteam.log_analyzer import analyze_access_logs
from sentinel_dast.blueteam.purple_loop import evaluate_detection, format_markdown
from sentinel_dast.core.finding_critic import evaluate_and_correlate_findings

logger = structlog.get_logger()

router = APIRouter(prefix="/blueteam", tags=["Blue Team"])

# Singletons
_ioc_checker: IOCChecker | None = None
_hardening: HardeningAnalyzer | None = None
_incidents: IncidentTracker | None = None
_evidence_vault: EvidenceVault | None = None


def get_evidence_vault() -> EvidenceVault:
    global _evidence_vault
    if _evidence_vault is None:
        _evidence_vault = EvidenceVault()
    return _evidence_vault


def get_ioc_checker() -> IOCChecker:
    global _ioc_checker
    if _ioc_checker is None:
        _ioc_checker = IOCChecker(
            abuseipdb_key=os.getenv("ABUSEIPDB_API_KEY"),
            otx_key=os.getenv("OTX_API_KEY"),
        )
    return _ioc_checker


def get_hardening() -> HardeningAnalyzer:
    global _hardening
    if _hardening is None:
        _hardening = HardeningAnalyzer()
    return _hardening


def get_incident_tracker() -> IncidentTracker:
    global _incidents
    if _incidents is None:
        _incidents = IncidentTracker()
    return _incidents


# ── Request / Response Models ─────────────────────────────────────


class IOCRequest(BaseModel):
    indicator: str = Field(..., min_length=1, max_length=500, description="IP, domain, or file hash to check")


class HardeningRequest(BaseModel):
    url: str = Field(..., min_length=5, max_length=2048)


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    description: str = ""
    severity: str = "medium"
    category: str = "vulnerability"
    source: str = ""
    scan_id: str | None = None
    finding_index: int | None = None
    ioc_indicators: list[str] = []
    tags: list[str] = []


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., description="New status: investigating, contained, resolved, closed, open")
    note: str = ""


class FindingHandoff(BaseModel):
    scan_id: str | None = None
    min_severity: str = Field(default="high", pattern="^(critical|high|medium)$")
    findings: list[dict] = Field(default_factory=list, max_length=200)


class IncidentNote(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)
    user: str = "analyst"


# ── IOC Endpoints ──────────────────────────────────────────────────


@router.post("/ioc/check")
async def check_ioc(req: IOCRequest):
    """Check an indicator (IP/domain/hash) against threat intelligence sources."""
    checker = get_ioc_checker()
    result = await checker.check(req.indicator.strip())
    return result.to_dict()


@router.post("/ioc/check/bulk")
async def check_ioc_bulk(indicators: list[str]):
    """Check multiple indicators at once. Max 50 per request."""
    if len(indicators) > 50:
        raise HTTPException(status_code=400, detail="Maximum 50 indicators per request")

    checker = get_ioc_checker()
    results = []
    for ind in indicators:
        result = await checker.check(ind.strip())
        results.append(result.to_dict())
    return {"results": results, "total": len(results)}


# ── Hardening Endpoints ────────────────────────────────────────────


@router.post("/hardening/analyze")
async def analyze_hardening(req: HardeningRequest):
    """Analyze a target's security hardening (headers, TLS, DNS, cookies)."""
    analyzer = get_hardening()
    report = await analyzer.analyze(req.url)
    return report.to_dict()


# ── Incident Endpoints ─────────────────────────────────────────────


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
async def create_incident(req: IncidentCreate):
    """Create a new security incident."""
    tracker = get_incident_tracker()
    incident = tracker.create(
        title=req.title,
        description=req.description,
        severity=req.severity,
        category=req.category,
        source=req.source,
        scan_id=req.scan_id,
        finding_index=req.finding_index,
        ioc_indicators=req.ioc_indicators,
        tags=req.tags,
    )
    return incident.to_dict()


@router.post("/incidents/from-findings", status_code=status.HTTP_201_CREATED)
async def incidents_from_findings(req: FindingHandoff):
    """Open Blue Team incidents for Red Team findings at or above min_severity."""
    opened = get_incident_tracker().open_from_findings(req.findings, req.scan_id, req.min_severity)
    return {"opened": [incident.to_dict() for incident in opened], "count": len(opened)}


@router.get("/incidents")
async def list_incidents(status_filter: str | None = None, severity: str | None = None):
    """List all incidents with optional filters."""
    tracker = get_incident_tracker()
    incidents = tracker.list_all(status=status_filter, severity=severity)
    return {"incidents": [i.to_dict() for i in incidents], "total": len(incidents)}


@router.get("/incidents/stats")
async def incident_stats():
    """Get incident statistics."""
    return get_incident_tracker().get_stats()


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str):
    """Get a specific incident with full timeline."""
    incident = get_incident_tracker().get(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident.to_dict()


@router.patch("/incidents/{incident_id}/status")
async def update_incident_status(incident_id: str, req: IncidentStatusUpdate):
    """Update incident status (with transition validation)."""
    incident = get_incident_tracker().update_status(incident_id, req.status, note=req.note)
    if not incident:
        raise HTTPException(status_code=400, detail="Invalid status transition or incident not found")
    return incident.to_dict()


@router.post("/incidents/{incident_id}/notes")
async def add_incident_note(incident_id: str, req: IncidentNote):
    """Add a note to an incident timeline."""
    incident = get_incident_tracker().add_note(incident_id, req.note, req.user)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident.to_dict()


@router.delete("/incidents/{incident_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_incident(incident_id: str):
    """Delete an incident."""
    if not get_incident_tracker().delete(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")


# ── Blue Team SAST / IaC / Secret Audit Endpoints ──────────────────


class CodeAuditRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=1024, description="Local directory path to audit")
    run_external_tools: bool = Field(default=False, description="Also invoke installed trivy/gitleaks binaries")


class EvidenceStoreRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=500_000)
    source: str = Field(..., min_length=1, max_length=200)
    kind: str = Field(default="scan_output", max_length=100)
    scan_id: str | None = None
    metadata: dict = Field(default_factory=dict)


class CriticRequest(BaseModel):
    findings: list[dict] = Field(default_factory=list, max_length=500)


@router.get("/sast/tools")
async def list_sast_tools():
    """List installed 3rd-party Blue Team SAST/SCA/Secret/IaC binaries."""
    tools = get_available_sast_tools()
    return {
        "builtin": ["sentinel-python-taint", "sentinel-secret-scanner", "sentinel-iac-analyzer"],
        "ecosystem_tools": tools,
        "installed_count": sum(1 for ok in tools.values() if ok),
    }


@router.post("/sast/analyze")
async def analyze_codebase(req: CodeAuditRequest):
    """Run deterministic Python AST taint tracking, secret scanning, and IaC/Dockerfile auditing."""
    try:
        return run_blueteam_code_audit(req.path, run_external_tools=req.run_external_tools)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ── Tamper-Evident Evidence Vault Endpoints ────────────────────────


@router.post("/evidence/store", status_code=status.HTTP_201_CREATED)
async def store_evidence(req: EvidenceStoreRequest):
    """Store an immutable SHA-256 content-addressed evidence artifact with secret redaction."""
    rec = get_evidence_vault().store(
        content=req.content,
        source=req.source,
        kind=req.kind,
        scan_id=req.scan_id,
        metadata=req.metadata,
    )
    return rec.to_dict()


@router.get("/evidence")
async def list_evidence(scan_id: str | None = None):
    """List stored evidence artifacts."""
    items = get_evidence_vault().list_all(scan_id=scan_id)
    return {"evidence": [i.to_dict() for i in items], "total": len(items)}


@router.get("/evidence/{evidence_id}/verify")
async def verify_evidence(evidence_id: str):
    """Cryptographically verify the SHA-256 integrity of a stored evidence artifact."""
    result = get_evidence_vault().verify_integrity(evidence_id)
    if not result.get("valid") and result.get("reason") == "Evidence record not found":
        raise HTTPException(status_code=404, detail="Evidence record not found")
    return result


@router.get("/evidence/{evidence_id}/redacted")
async def get_redacted_evidence(evidence_id: str):
    """Read the secret-redacted copy of an evidence artifact."""
    text = get_evidence_vault().read_redacted(evidence_id)
    if text is None:
        raise HTTPException(status_code=404, detail="Evidence record not found")
    return {"evidence_id": evidence_id, "redacted_content": text}


# ── Independent False-Positive Critic & Correlator ─────────────────


@router.post("/findings/critic")
async def run_finding_critic(req: CriticRequest):
    """Deduplicate, cross-correlate, and score false-positive likelihood for findings."""
    return evaluate_and_correlate_findings(req.findings)


# ── SIEM (Sigma), WAF (ModSecurity), and Nginx Rule Generator ──────


class RuleGenerateRequest(BaseModel):
    findings: list[dict] = Field(default_factory=list, max_length=500)
    target: str = Field(default="", max_length=500)


class LogAnalyzeRequest(BaseModel):
    log_text: str = Field(..., min_length=1, max_length=2_000_000)
    brute_force_threshold: int = Field(default=10, ge=3, le=1000)
    create_incidents: bool = Field(default=False)
    redirect_allow_hosts: list[str] = Field(
        default_factory=list, max_length=100, description="The site's own hosts; redirects to them are not alerts"
    )


class PurpleEvaluateRequest(BaseModel):
    log_text: str = Field(..., min_length=1, max_length=5_000_000)
    findings: list[dict] = Field(default_factory=list, max_length=2000)
    scan_id: str | None = Field(default=None, max_length=200, description="Use the findings of a stored scan")


@router.post("/rules/generate")
async def generate_rules(req: RuleGenerateRequest):
    """Generate Sigma SIEM rules, ModSecurity WAF rules, and Nginx hardening snippets."""
    return generate_defensive_rules(req.findings, target=req.target)


# ── Active Access Log Threat Analyzer ──────────────────────────────


@router.post("/logs/analyze")
async def analyze_logs(req: LogAnalyzeRequest):
    """Analyze Apache/Nginx or JSON access logs for active attacks and brute-force bursts."""
    # CPU-bound over up to 2 MB of text: keep it off the event loop.
    report = await run_in_threadpool(
        analyze_access_logs,
        req.log_text,
        brute_force_threshold=req.brute_force_threshold,
        redirect_allow_hosts=req.redirect_allow_hosts,
    )
    opened_incidents = 0
    if req.create_incidents and report["alerts"]:
        handoff = [
            {
                "title": a["title"],
                "description": f"{a['recommendation']} Samples: {', '.join(a.get('sample_paths', []))}",
                "severity": a["severity"],
            }
            for a in report["alerts"]
        ]
        opened = get_incident_tracker().open_from_findings(handoff, scan_id="log-analyzer", min_severity="high")
        opened_incidents = len(opened)
    report["incidents_opened"] = opened_incidents
    return report


# ── Purple Team loop ────────────────────────────────────────────────


@router.post("/purple/evaluate")
async def evaluate_purple_loop(req: PurpleEvaluateRequest) -> dict[str, Any]:
    """Did the log analyzer, Sigma and ModSecurity rules catch the attacks a scan proved?"""
    findings = list(req.findings)
    if req.scan_id:
        from sentinel_dast.core.scan_repository import get_persistent_scan_store

        scan = get_persistent_scan_store().get_scan(req.scan_id)
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        for result in scan.get("results") or []:
            findings.extend(v for v in result.get("vulnerabilities") or [] if isinstance(v, dict))
    if not findings:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No findings to evaluate")
    report = await run_in_threadpool(evaluate_detection, findings, req.log_text)
    return {**report.to_dict(), "markdown": format_markdown(report)}


# ── CISA KEV 2025/2026 & OWASP 2025 Threat Intelligence ────────────


class KEVMatchRequest(BaseModel):
    technologies: list[str] = Field(..., min_length=1, max_length=100)
    include_live_feed: bool = Field(default=False)


@router.get("/kev/advisories")
async def list_kev_advisories(live: bool = False, limit: int = 30):
    """Return 2025-2026 critical server KEV advisories (optionally synced with live CISA KEV feed)."""
    live_items = await fetch_live_cisa_kev(limit=min(limit, 100)) if live else []
    return {
        "baseline_2025_2026": BUILTIN_KEV_ADVISORIES,
        "live_cisa_kev": live_items,
        "total": len(BUILTIN_KEV_ADVISORIES) + len(live_items),
    }


@router.post("/kev/match")
async def match_kev(req: KEVMatchRequest):
    """Passively match server banners or software inventory against 2025-2026 KEV advisories."""
    live_items = await fetch_live_cisa_kev(limit=100) if req.include_live_feed else []
    return match_technologies_against_kev(req.technologies, live_entries=live_items)


@router.get("/standards/owasp-2025")
async def get_owasp_2025_standards():
    """Return OWASP Web Top 10:2025 and OWASP LLM/GenAI Top 10:2025 reference catalogs."""
    return OWASP_2025_STANDARDS


# ── Multi-Language Repo Security Audit (Endpoints, SAST, Secrets, Supply Chain, CI/CD) ──


class RepoAuditRequest(BaseModel):
    path: str = Field(default=".", min_length=1, max_length=500)
    max_items_per_group: int = Field(default=100, ge=10, le=500)


@router.post("/repo-audit")
async def run_repo_security_audit(req: RepoAuditRequest):
    """Run read-only multi-language endpoint inventory, static pattern, secret, supply-chain, and CI/CD audit."""
    from sentinel_dast.blueteam.repo_audit import audit_repository

    try:
        return audit_repository(req.path, max_items_per_group=req.max_items_per_group)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/repo-audit/export")
async def export_repo_security_audit(req: RepoAuditRequest, format: str = "pdf"):
    """Export a local repository security audit offline (no AI calls) as PDF, MD, or TXT."""
    from fastapi.responses import PlainTextResponse, Response

    from sentinel_dast.blueteam.repo_audit import audit_repository, repo_audit_to_scan_dict
    from sentinel_dast.reporting.offline_report import (
        render_markdown_report,
        render_pdf_report,
        render_plain_txt_report,
    )

    try:
        audit = audit_repository(req.path, max_items_per_group=req.max_items_per_group)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scan_dict = repo_audit_to_scan_dict(audit)
    sid = scan_dict["scan_id"]
    fmt = format.lower().strip()

    if fmt == "pdf":
        return Response(
            content=render_pdf_report(scan_dict, scan_id=sid),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{sid}.pdf"'},
        )
    if fmt in {"md", "markdown"}:
        return PlainTextResponse(
            content=render_markdown_report(scan_dict, scan_id=sid),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{sid}.md"'},
        )
    if fmt in {"txt", "text"}:
        return PlainTextResponse(
            content=render_plain_txt_report(scan_dict, scan_id=sid),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{sid}.txt"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported format. Use pdf, md, or txt.")
