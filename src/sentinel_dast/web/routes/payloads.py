"""Payload library and bug bounty program scope checks."""

import logging

from fastapi import APIRouter, HTTPException
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger(__name__)

router = APIRouter()


# ── Payloads ──────────────────────────────────────────────────────────
@router.get("/api/payloads")
async def get_payloads(category: str | None = None, tag: str | None = None, search: str | None = None):
    from sentinel_dast.core.payload_manager import PayloadManager

    pm = PayloadManager()
    rows = pm.get_payloads_by_category(category) if category else pm.payloads
    if tag:
        rows = [row for row in rows if tag.lower() in [t.lower() for t in row["tags"]]]
    if search:
        needle = search.lower()
        rows = [
            row
            for row in rows
            if needle in row["id"].lower() or needle in row["name"].lower() or needle in row["payload"].lower()
        ]
    return rows


@router.get("/api/programs")
async def list_programs():
    """Configured bug bounty programs (read from config/programs/*.yml)."""
    from sentinel_dast.core.programs import ProgramStore

    return [program.to_dict() for program in ProgramStore().load_all()]


@router.get("/api/programs/{program_id}/check")
async def check_program_scope(program_id: str, target: str):
    """Say whether a URL is inside a program's scope, and why."""
    from sentinel_dast.core.programs import ProgramError, ProgramStore

    try:
        program = ProgramStore().load(program_id)
    except ProgramError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    # allows() may resolve the host (excluded CIDR ranges): keep it off the event loop.
    allowed, reason = await run_in_threadpool(program.allows, target)
    return {"program": program.id, "target": target, "in_scope": allowed, "reason": reason}


@router.get("/api/payloads/stats")
async def get_payload_stats():
    """Counts per category plus how many vectors have an automatic oracle."""
    from sentinel_dast.core.payload_library import get_payload_library

    return get_payload_library().stats()


@router.get("/api/payloads/suggest")
async def suggest_payloads(url: str):
    """Suggest relevant reference test categories based on query parameter names in a URL."""
    from sentinel_dast.core.payload_manager import PayloadManager

    pm = PayloadManager()
    matches = pm.suggest_payloads_for_url(url)
    return {"url": url, "count": len(matches), "suggestions": matches}


@router.get("/api/payloads/{payload_id}/guide")
async def get_payload_guide(payload_id: str):
    from sentinel_dast.core.payload_manager import PayloadManager

    pm = PayloadManager()
    guide = pm.get_attack_guide(payload_id)
    if not guide:
        raise HTTPException(status_code=404, detail="Payload not found")
    return guide
