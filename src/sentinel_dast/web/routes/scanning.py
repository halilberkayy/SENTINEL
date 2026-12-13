"""Module catalogue, playbooks, scan templates and scan start."""

import logging
import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException

from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.security.licensing import get_license_manager, get_module_tier, is_offensive_module

from ..schemas import (
    PlaybookRunRequest,
    ScanRequest,
)
from ..state import playbook_runs, scan_manager
from ..tasks import _run_playbook_task, run_scan_task

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/api/modules")
async def get_modules():
    from sentinel_dast.core.scan_templates import BOUNTY_MODULES

    recommended = set(BOUNTY_MODULES)
    is_licensed = bool(get_license_manager().get_status().get("licensed"))
    modules = []
    for mod_id, mod_obj in scan_manager.engine.modules.items():
        requires_lic = is_offensive_module(mod_id)
        modules.append(
            {
                "id": mod_id,
                "name": mod_obj.name,
                "description": getattr(mod_obj, "description", "No description available"),
                "recommended": mod_id in recommended,
                "tier": get_module_tier(mod_id),
                "requires_license": requires_lic,
                "locked": requires_lic and not is_licensed,
            }
        )
    return modules


# ── Autonomous Corporate Playbooks ───────────────────────────────────
@router.get("/api/playbooks")
async def get_all_playbooks():
    from sentinel_dast.core.playbooks import list_playbooks

    items = list_playbooks(get_license_manager())
    return {"playbooks": items, "count": len(items)}


@router.get("/api/playbooks/runs/{run_id}")
async def get_playbook_run(run_id: str):
    run = playbook_runs.get(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return run


@router.get("/api/playbooks/{playbook_id}")
async def get_single_playbook(playbook_id: str):
    from sentinel_dast.core.playbooks import get_playbook

    pb = get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")
    is_licensed = bool(get_license_manager().get_status().get("licensed"))
    return pb.to_dict(is_licensed=is_licensed)


@router.post("/api/playbooks/{playbook_id}/run")
async def start_playbook_run(playbook_id: str, request: PlaybookRunRequest, background_tasks: BackgroundTasks):
    from sentinel_dast.core.playbooks import get_playbook

    pb = get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")

    url = request.url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # Enforce Ed25519 offensive license upfront before scheduling background run
    try:
        get_license_manager().require_offensive_license(pb.all_modules, target_url=url)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    run_id = f"pb_{uuid.uuid4().hex[:8]}"
    playbook_runs[run_id] = {
        "run_id": run_id,
        "playbook_id": pb.id,
        "playbook_name": pb.name,
        "target_url": url,
        "status": "starting",
        "stages": [
            {"id": s.id, "name": s.name, "modules": list(s.modules), "status": "pending", "findings_count": 0}
            for s in pb.stages
        ],
        "total_vulnerabilities": 0,
    }
    background_tasks.add_task(_run_playbook_task, run_id, pb.id, url, request.scope)
    return {"run_id": run_id, "playbook_id": pb.id, "message": f"Autonomous playbook '{pb.name}' started"}


# ── Scan templates ────────────────────────────────────────────────────
@router.get("/api/templates")
async def get_scan_templates(category: str | None = None, tag: str | None = None):
    from sentinel_dast.core.scan_templates import get_template_manager

    manager = get_template_manager()
    if category:
        templates = manager.get_templates_by_category(category)
    elif tag:
        templates = manager.get_templates_by_tag(tag)
    else:
        templates = manager.get_all_templates()
    return {"templates": templates, "count": len(templates), "categories": manager.get_categories()}


@router.get("/api/templates/{template_id}")
async def get_template_details(template_id: str):
    from sentinel_dast.core.scan_templates import get_template_manager

    manager = get_template_manager()
    template = manager.get_template_dict(template_id)
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")
    return template


@router.post("/api/scan/start/template/{template_id}")
async def start_scan_from_template(template_id: str, url: str, background_tasks: BackgroundTasks):
    from sentinel_dast.core.scan_templates import get_template_manager

    manager = get_template_manager()
    template = manager.get_template(template_id)
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        get_license_manager().require_offensive_license(template.modules, target_url=url)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    scan_id = uuid.uuid4().hex[:8]
    scan_manager.active_scans[scan_id] = {
        "url": url,
        "status": "starting",
        "results": [],
        "progress": 0,
        "template": template_id,
    }
    background_tasks.add_task(run_scan_task, scan_id, url, template.modules)
    return {
        "scan_id": scan_id,
        "message": f"Scan started with template: {template.name}",
        "template": template_id,
        "modules": template.modules,
    }


@router.post("/api/scan/start")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    url = request.url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    modules = request.modules
    if request.auto and not modules:
        from sentinel_dast.core.orchestration import DISCOVERY_SEED

        modules = list(DISCOVERY_SEED)

    try:
        get_license_manager().require_offensive_license(modules, target_url=url)
    except LicenseError as exc:
        raise HTTPException(status_code=403, detail=exc.message) from exc

    scan_id = uuid.uuid4().hex[:8]
    scan_manager.active_scans[scan_id] = {"url": url, "status": "starting", "results": [], "progress": 0}
    background_tasks.add_task(run_scan_task, scan_id, url, modules, request.auto)
    return {"scan_id": scan_id, "message": "Scan started"}
