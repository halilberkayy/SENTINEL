"""
SENTINEL Web UI application.
FastAPI-based web dashboard with WebSocket progress reporting.
"""

import logging
import os

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from sentinel_dast.api.v1.blueteam import router as blueteam_router
from sentinel_dast.api.v1.engagements import router as engagement_router

from .routes import ai, license, mitre, pages, payloads, scanning, scans, settings, tools, ws
from .schemas import (  # noqa: F401 - re-exported for callers of the old single-module layout
    AIReportRequest,
    FFufRequest,
    GobusterRequest,
    LicenseActivateRequest,
    NmapRequest,
    NucleiRequest,
    PlaybookRunRequest,
    ScanRequest,
    SettingsUpdate,
    WordlistRequest,
)
from .security import (  # noqa: F401 - re-exported
    LOCAL_DASHBOARD_HOSTS,
    MIN_DASHBOARD_TOKEN_LENGTH,
    PUBLIC_DASHBOARD_PATHS,
    PUBLIC_DASHBOARD_PREFIXES,
    SAFE_HTTP_METHODS,
    add_dashboard_security_headers,
    check_local_browser_request,
    dashboard_csp,
    enforce_dashboard_auth,
    guard_local_dashboard,
    has_valid_dashboard_auth_config,
    is_dashboard_auth_required,
    is_remote_dashboard_enabled,
    validate_dashboard_remote_auth,
    verify_dashboard_credential,
)
from .state import playbook_runs, scan_manager  # noqa: F401 - re-exported
from .tasks import (  # noqa: F401 - re-exported
    WORDLIST_ROOTS,
    _generate_ai_report_task,
    _run_playbook_task,
    _run_tool_task,
    resolve_tool_wordlist,
    run_scan_task,
)

# Setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

load_dotenv()
api_key_status = "FOUND" if os.getenv("GOOGLE_AI_API_KEY") else "MISSING"
logger.info(f"AI CONFIGURATION STATUS: GOOGLE_AI_API_KEY is {api_key_status}")

app = FastAPI(title="SENTINEL")

# Middleware order matters: each one added wraps the previous, so the auth
# check runs first, then security headers, then the local-mode browser guard.
app.middleware("http")(guard_local_dashboard)
app.middleware("http")(add_dashboard_security_headers)
app.middleware("http")(enforce_dashboard_auth)

# Routers are included in the order the routes were declared before the split,
# so path matching (e.g. /api/scans/history before /api/scans/{scan_id}) is unchanged.
app.include_router(pages.health_router)

# Static files
app.mount("/static", StaticFiles(directory="web/static"), name="static")

app.include_router(blueteam_router, prefix="/api/v1")
app.include_router(engagement_router, prefix="/api/v1")

app.include_router(license.router)
app.include_router(pages.index_router)
app.include_router(scanning.router)
app.include_router(settings.router)
app.include_router(tools.router)
app.include_router(payloads.router)
app.include_router(scans.router)
app.include_router(ai.router)
app.include_router(ws.router)
app.include_router(mitre.router)
app.include_router(pages.router)
