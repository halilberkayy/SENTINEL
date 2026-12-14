"""Scan history, details, diff and report export."""

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from sentinel_dast._version import __version__

from ..state import scan_manager

logger = logging.getLogger(__name__)

router = APIRouter()


# ── Scan history ──────────────────────────────────────────────────────
@router.get("/api/scans/history")
async def get_scan_history(limit: int = 50) -> dict[str, Any]:
    scans = scan_manager.get_recent_scans(limit)
    return {"scans": scans, "count": len(scans)}


@router.get("/api/scans/{scan_id}")
async def get_scan_details(scan_id: str):
    scan = scan_manager.get_scan_results(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str, request: Request) -> dict[str, str]:
    store = scan_manager.store
    if hasattr(store, "get_audit_log"):
        client = request.client.host if request.client else "unknown"
        deleted = store.delete_scan(scan_id, actor=f"dashboard@{client}")
    else:
        deleted = store.delete_scan(scan_id)
    if deleted:
        scan_manager.last_scan_results.pop(scan_id, None)
        return {"message": "Scan deleted successfully"}
    raise HTTPException(status_code=404, detail="Scan not found")


@router.get("/api/audit")
async def get_audit_log(limit: int = 100) -> dict[str, Any]:
    """Audit log and chain check. Available with SENTINEL_SCAN_STORE=sqlite."""
    store = scan_manager.store
    if not hasattr(store, "get_audit_log"):
        raise HTTPException(status_code=404, detail="Audit log needs SENTINEL_SCAN_STORE=sqlite")
    limit = max(1, min(int(limit), 1000))
    return {"entries": store.get_audit_log(limit), "chain": store.verify_audit_chain()}


@router.get("/api/scans/diff/{baseline_id}/{current_id}")
async def diff_two_scans(baseline_id: str, current_id: str):
    """Compare two stored scans to identify new, resolved, and persistent findings."""
    from sentinel_dast.core.scan_diff import diff_scans

    baseline = scan_manager.get_scan_results(baseline_id)
    current = scan_manager.get_scan_results(current_id)
    if not baseline:
        raise HTTPException(status_code=404, detail=f"Baseline scan '{baseline_id}' not found")
    if not current:
        raise HTTPException(status_code=404, detail=f"Current scan '{current_id}' not found")
    return diff_scans(baseline, current)


@router.get("/api/scans/{scan_id}/export")
async def export_scan_report(scan_id: str, format: str = "json"):
    """Export any stored scan offline (no AI calls) as PDF, MD, TXT, HTML, JSON, or SARIF."""
    import json as json_lib

    from sentinel_dast.reporting.offline_report import (
        extract_scan_vulnerabilities,
        render_html_report,
        render_markdown_report,
        render_pdf_report,
        render_plain_txt_report,
    )

    scan = scan_manager.get_scan_results(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    fmt = format.lower().strip()
    if fmt == "json":
        body = json_lib.dumps(scan, indent=2, default=str)
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.json"'},
        )

    vulns = extract_scan_vulnerabilities(scan)

    if fmt == "sarif":
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "SENTINEL", "version": __version__, "rules": []}},
                    "results": [
                        {
                            "ruleId": str(v.get("cwe_id") or v.get("type") or "SENTINEL-FINDING"),
                            "level": "error" if str(v.get("severity")).lower() in {"critical", "high"} else "warning",
                            "message": {"text": f"{v.get('title', 'Finding')}: {v.get('description', '')}"},
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": str(scan.get("url", ""))}}}
                            ],
                        }
                        for v in vulns
                    ],
                }
            ],
        }
        return Response(
            content=json_lib.dumps(sarif_doc, indent=2),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.sarif"'},
        )

    if fmt in {"md", "markdown"}:
        return PlainTextResponse(
            content=render_markdown_report(scan, scan_id=scan_id),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.md"'},
        )

    if fmt in {"txt", "text"}:
        return PlainTextResponse(
            content=render_plain_txt_report(scan, scan_id=scan_id),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.txt"'},
        )

    if fmt == "pdf":
        pdf_bytes = render_pdf_report(scan, scan_id=scan_id)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.pdf"'},
        )

    if fmt == "html":
        return HTMLResponse(
            content=render_html_report(scan, scan_id=scan_id),
            headers={"Content-Disposition": f'attachment; filename="sentinel_{scan_id}.html"'},
        )

    raise HTTPException(
        status_code=400,
        detail="Unsupported export format. Use pdf, md, txt, html, json, or sarif.",
    )
