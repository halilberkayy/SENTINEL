"""AI narrator, proof-of-concept generation and CVSS lookups."""

import logging
import os

from fastapi import APIRouter, BackgroundTasks, HTTPException

from ..schemas import (
    AIReportRequest,
)
from ..state import scan_manager
from ..tasks import _generate_ai_report_task

logger = logging.getLogger(__name__)

router = APIRouter()


# ── AI narrator ───────────────────────────────────────────────────────
@router.get("/api/ai/status")
async def get_ai_status():
    from sentinel_dast.reporting.ai_narrator import is_external_ai_opt_in_enabled

    api_key = os.getenv("GOOGLE_AI_API_KEY")
    opt_in = is_external_ai_opt_in_enabled()
    return {
        "available": bool(api_key) and opt_in,
        "enabled": bool(api_key) and opt_in,
        "key_configured": bool(api_key),
        "opt_in_enabled": opt_in,
        "provider": os.getenv("AI_PROVIDER", "gemini"),
        "model": os.getenv("AI_MODEL", "models/gemini-2.5-flash"),
    }


@router.post("/api/ai/generate")
async def generate_ai_report(request: AIReportRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.reporting.ai_narrator import is_external_ai_opt_in_enabled, sanitize_scan_data_for_ai

    if not is_external_ai_opt_in_enabled() or not request.opt_in_external_ai:
        raise HTTPException(
            status_code=403,
            detail=(
                "Outbound AI report generation requires explicit opt-in. "
                "Set SENTINEL_AI_OPT_IN=true on the server and pass opt_in_external_ai=true "
                "in the request. Local report exports (/api/scans/{scan_id}/export) remain available offline."
            ),
        )

    api_key = os.getenv("GOOGLE_AI_API_KEY")
    if not api_key:
        raise HTTPException(status_code=400, detail="AI not configured. Set GOOGLE_AI_API_KEY in .env file")

    scan_results = scan_manager.get_scan_results(request.scan_id)
    if not scan_results:
        recent = scan_manager.get_recent_scans(limit=1)
        if recent:
            scan_results = recent[0]

    if not scan_results:
        raise HTTPException(status_code=404, detail="Scan results not found. Make sure a scan has completed.")

    sanitized_payload = sanitize_scan_data_for_ai(scan_results, detailed=True)
    background_tasks.add_task(
        _generate_ai_report_task,
        request.scan_id,
        sanitized_payload,
        request.report_type,
        request.language,
        True,
    )
    return {"message": "AI report generation started", "scan_id": request.scan_id}


@router.get("/api/poc/{scan_id}/{vuln_index}")
async def get_poc(scan_id: str, vuln_index: int):
    from sentinel_dast.reporting.poc_generator import PoCGenerator

    if vuln_index < 0:
        raise HTTPException(status_code=400, detail="Vulnerability index must be non-negative")

    scan_results = scan_manager.get_scan_results(scan_id)
    if not scan_results:
        raise HTTPException(status_code=404, detail="Scan results not found")

    all_vulns = []
    for result in scan_results.get("results", []):
        for vuln in result.get("vulnerabilities", []):
            all_vulns.append(vuln)

    if vuln_index >= len(all_vulns):
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    vuln = all_vulns[vuln_index]
    poc = PoCGenerator()
    pocs = poc.generate_poc(vuln)
    return {"vulnerability": vuln.get("title", "Unknown"), "pocs": pocs}


@router.get("/api/cvss/{vuln_type}")
async def get_cvss_info(vuln_type: str):
    from sentinel_dast.core.cvss import get_cvss_for_vulnerability, get_cwe_for_vulnerability

    result = get_cvss_for_vulnerability(vuln_type)
    cwe = get_cwe_for_vulnerability(vuln_type)
    if result:
        return {
            "vuln_type": vuln_type,
            "cvss_score": result.score,
            "severity": result.severity,
            "vector": result.vector_string,
            "cwe": cwe,
            "details": result.to_dict(),
        }
    return {"vuln_type": vuln_type, "message": "No CVSS data available"}
