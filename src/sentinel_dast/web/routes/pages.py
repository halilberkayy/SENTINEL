"""HTML pages and the health check."""

import logging

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from sentinel_dast._version import __version__

from ..security import is_dashboard_auth_required

logger = logging.getLogger(__name__)

# Three routers so the app can include each where its routes were declared
# before the split: /health ahead of the static mount, / after licensing,
# and the campaign pages last.
health_router = APIRouter()
index_router = APIRouter()
router = APIRouter()


@health_router.get("/health")
async def dashboard_health():
    """Health check endpoint for the local web dashboard."""
    return {
        "status": "healthy",
        "service": "sentinel-dashboard",
        "version": __version__,
        "auth_required": is_dashboard_auth_required(),
    }


# ── Core routes ──────────────────────────────────────────────────────
@index_router.get("/")
async def get():
    with open("web/index.html") as f:
        return HTMLResponse(content=f.read())


# ── Red Team Campaign Dashboard ──────────────────────────────────────
@router.get("/campaigns")
async def campaigns_page():
    """Campaign dashboard page."""
    try:
        with open("web/campaigns.html") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Campaign dashboard not found</h1>", status_code=404)


@router.get("/attack-map")
async def attack_map_page():
    """MITRE ATT&CK heatmap page."""
    try:
        with open("web/attack_map.html") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Attack map not found</h1>", status_code=404)
