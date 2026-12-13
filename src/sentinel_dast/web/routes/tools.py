"""External tools: nmap, gobuster, nikto, nuclei, ffuf and wordlists."""

import logging
import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException

from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.security.licensing import get_license_manager

from ..schemas import (
    FFufRequest,
    GobusterRequest,
    NmapRequest,
    NucleiRequest,
    WordlistRequest,
)
from ..state import scan_manager
from ..tasks import _run_tool_task, resolve_tool_wordlist

logger = logging.getLogger(__name__)

router = APIRouter()


# ── External tools ────────────────────────────────────────────────────
@router.get("/api/external-tools")
async def get_external_tools_status():
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    runner = ExternalCommandRunner()
    tools = runner.get_available_tools()
    return {"tools": tools, "available_count": sum(1 for v in tools.values() if v), "total_count": len(tools)}


@router.post("/api/tools/nmap")
async def run_nmap_scan(request: NmapRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    try:
        get_license_manager().require_offensive_tool("nmap", target_url=request.target)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    runner = ExternalCommandRunner()
    if not runner.check_tool_available("nmap"):
        raise HTTPException(status_code=400, detail="Nmap is not installed on the system")

    scan_id = f"nmap_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "nmap", "target": request.target}
    background_tasks.add_task(_run_tool_task, scan_id, "nmap", request.target, request.profile)
    return {"scan_id": scan_id, "message": "Nmap scan started"}


@router.post("/api/tools/gobuster")
async def run_gobuster_scan(request: GobusterRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    try:
        get_license_manager().require_offensive_tool("gobuster", target_url=request.target)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    runner = ExternalCommandRunner()
    if not runner.check_tool_available("gobuster") and not runner.check_tool_available("dirb"):
        raise HTTPException(status_code=400, detail="Neither Gobuster nor Dirb is installed")

    scan_id = f"gobuster_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "gobuster", "target": request.target}
    background_tasks.add_task(_run_tool_task, scan_id, "gobuster", request.target)
    return {"scan_id": scan_id, "message": "Directory scan started"}


@router.post("/api/tools/nikto")
async def run_nikto_scan(request: NmapRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    try:
        get_license_manager().require_offensive_tool("nikto", target_url=request.target)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    runner = ExternalCommandRunner()
    if not runner.check_tool_available("nikto"):
        raise HTTPException(status_code=400, detail="Nikto is not installed")

    scan_id = f"nikto_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "nikto", "target": request.target}
    background_tasks.add_task(_run_tool_task, scan_id, "nikto", request.target)
    return {"scan_id": scan_id, "message": "Nikto scan started"}


@router.post("/api/tools/wordlist")
async def generate_wordlist(request: WordlistRequest, background_tasks: BackgroundTasks):
    scan_id = f"wordlist_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "wordlist", "target": request.target}
    background_tasks.add_task(_run_tool_task, scan_id, "wordlist", request.target)
    return {"scan_id": scan_id, "message": "Wordlist generation started"}


@router.post("/api/tools/nuclei")
async def run_nuclei_scan(request: NucleiRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    try:
        get_license_manager().require_offensive_tool("nuclei", target_url=request.target)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    runner = ExternalCommandRunner()
    if not runner.check_tool_available("nuclei"):
        raise HTTPException(status_code=400, detail="Nuclei is not installed on the system")

    scan_id = f"nuclei_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "nuclei", "target": request.target}
    background_tasks.add_task(
        _run_tool_task, scan_id, "nuclei", request.target, request.severity, {"tags": request.tags}
    )
    return {"scan_id": scan_id, "message": "Nuclei active template scan started"}


@router.post("/api/tools/ffuf")
async def run_ffuf_scan(request: FFufRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    try:
        get_license_manager().require_offensive_tool("ffuf", target_url=request.target)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    runner = ExternalCommandRunner()
    if not runner.check_tool_available("ffuf"):
        raise HTTPException(status_code=400, detail="ffuf is not installed on the system")

    scan_id = f"ffuf_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "ffuf", "target": request.target}
    wordlist = None
    if request.wordlist:
        wordlist = resolve_tool_wordlist(request.wordlist)
        if wordlist is None:
            raise HTTPException(
                status_code=400,
                detail="Wordlist must be a .txt file inside wordlists/ or output/wordlists/.",
            )
    background_tasks.add_task(
        _run_tool_task,
        scan_id,
        "ffuf",
        request.target,
        "quick",
        {"wordlist": wordlist, "threads": request.threads},
    )
    return {"scan_id": scan_id, "message": "FFuf fuzzing scan started"}


@router.get("/api/tools/wordlists")
async def list_generated_wordlists():
    from pathlib import Path

    wordlist_dir = Path("output/wordlists")
    if not wordlist_dir.exists():
        return {"wordlists": []}

    wordlists = []
    for f in wordlist_dir.glob("*.txt"):
        wordlists.append({"name": f.name, "path": str(f), "size": f.stat().st_size, "lines": sum(1 for _ in f.open())})
    return {"wordlists": wordlists}
