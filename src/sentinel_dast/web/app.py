"""
SENTINEL Web UI application.
FastAPI-based web dashboard with WebSocket progress reporting.
"""

import asyncio
import hmac
import logging
import os
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from sentinel_dast._version import __version__
from sentinel_dast.api.v1.blueteam import router as blueteam_router
from sentinel_dast.api.v1.engagements import router as engagement_router
from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.security.auth import AuthenticationManager
from sentinel_dast.core.security.licensing import get_license_manager, get_module_tier, is_offensive_module

from .scan_manager import ScanManager

# Setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

load_dotenv()
api_key_status = "FOUND" if os.getenv("GOOGLE_AI_API_KEY") else "MISSING"
logger.info(f"AI CONFIGURATION STATUS: GOOGLE_AI_API_KEY is {api_key_status}")

app = FastAPI(title="SENTINEL")

# ── Dashboard access control (local-only by default, fail-closed remote mode) ──
MIN_DASHBOARD_TOKEN_LENGTH = 24
PUBLIC_DASHBOARD_PATHS = frozenset({"/", "/health", "/campaigns", "/attack-map"})
PUBLIC_DASHBOARD_PREFIXES = ("/static/",)


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _get_dashboard_static_token() -> str:
    return os.getenv("SENTINEL_WEB_AUTH_TOKEN", "").strip()


def _get_dashboard_jwt_secret() -> str:
    return (os.getenv("SENTINEL_JWT_SECRET") or os.getenv("JWT_SECRET_KEY") or "").strip()


def is_remote_dashboard_enabled() -> bool:
    """Return True when remote dashboard binding was explicitly opted into."""
    return _env_truthy("SENTINEL_WEB_ALLOW_REMOTE")


def is_dashboard_auth_required() -> bool:
    """Return True whenever dashboard endpoints must enforce bearer/JWT auth."""
    return (
        is_remote_dashboard_enabled() or _env_truthy("SENTINEL_WEB_REQUIRE_AUTH") or bool(_get_dashboard_static_token())
    )


def has_valid_dashboard_auth_config() -> bool:
    """Return True if a strong static token (>=24 chars) or JWT secret is configured."""
    static_token = _get_dashboard_static_token()
    if len(static_token) >= MIN_DASHBOARD_TOKEN_LENGTH:
        return True
    return bool(_get_dashboard_jwt_secret())


def validate_dashboard_remote_auth() -> None:
    """Fail closed when remote dashboard access is requested without valid auth config."""
    if not has_valid_dashboard_auth_config():
        raise RuntimeError(
            "Remote dashboard access requires authentication configuration. "
            f"Set SENTINEL_WEB_AUTH_TOKEN (at least {MIN_DASHBOARD_TOKEN_LENGTH} characters) "
            "or SENTINEL_JWT_SECRET / JWT_SECRET_KEY before binding to a non-loopback address."
        )


def verify_dashboard_credential(
    auth_header: str | None = None,
    query_token: str | None = None,
    header_token: str | None = None,
) -> tuple[bool, str]:
    """Verify a dashboard Bearer token or SENTINEL JWT using existing auth components."""
    candidate = ""
    if auth_header:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            candidate = parts[1].strip()
    if not candidate and header_token:
        candidate = header_token.strip()
    if not candidate and query_token:
        candidate = query_token.strip()

    if not candidate:
        return False, "Missing authentication credentials"

    expected_static = _get_dashboard_static_token()
    if len(expected_static) >= MIN_DASHBOARD_TOKEN_LENGTH and hmac.compare_digest(candidate, expected_static):
        return True, "static_token"

    jwt_secret = _get_dashboard_jwt_secret()
    if jwt_secret:
        try:
            auth_manager = AuthenticationManager(secret_key=jwt_secret)
            token_data = auth_manager.verify_token(candidate)
            if token_data is not None:
                return True, "jwt"
            return False, "Invalid or expired bearer token"
        except Exception:
            return False, "Invalid or expired bearer token"

    return False, "Invalid credentials"


# ── Local-mode browser guard (DNS rebinding and cross-site requests) ──
# Without a token the dashboard trusts whoever can reach 127.0.0.1. A web page
# the operator happens to visit can reach it too: through DNS rebinding (its
# own hostname resolving to 127.0.0.1) or a cross-site form/WebSocket. The
# Host and Origin headers are what tell those apart from the operator's own tab.
LOCAL_DASHBOARD_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _allowed_dashboard_hosts() -> set[str]:
    extra = os.getenv("SENTINEL_WEB_ALLOWED_HOSTS", "")
    return set(LOCAL_DASHBOARD_HOSTS) | {h.strip().lower().strip("[]") for h in extra.split(",") if h.strip()}


def _hostname_of(value: str | None) -> str:
    """Hostname from a Host header (``host[:port]``) or an Origin (``scheme://host[:port]``)."""
    from urllib.parse import urlsplit

    if not value:
        return ""
    value = value.strip()
    if "://" not in value:
        value = "//" + value
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def check_local_browser_request(
    method: str, host: str | None, origin: str | None, fetch_site: str | None
) -> str | None:
    """Return a refusal reason for a local-mode request a hostile page could have sent, else None."""
    allowed = _allowed_dashboard_hosts()
    if _hostname_of(host) not in allowed:
        return "Host header is not a local dashboard address (possible DNS rebinding)."
    if method.upper() in SAFE_HTTP_METHODS:
        return None
    if origin and origin != "null":
        if _hostname_of(origin) not in allowed:
            return "Cross-origin request refused."
    elif origin == "null" or (fetch_site or "").lower() == "cross-site":
        return "Cross-site request refused."
    return None


@app.middleware("http")
async def guard_local_dashboard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """In local (tokenless) mode, refuse requests that did not come from a local dashboard tab."""
    if not is_dashboard_auth_required():
        reason = check_local_browser_request(
            request.method,
            request.headers.get("host"),
            request.headers.get("origin"),
            request.headers.get("sec-fetch-site"),
        )
        if reason:
            return JSONResponse(status_code=403, content={"detail": reason})
    return await call_next(request)


def dashboard_csp(host: str | None) -> str:
    """Content-Security-Policy for the dashboard pages.

    Scan results echo attacker-controlled target data into this UI, so the page
    may only run its own scripts. Styles stay inline-capable because the
    templates use style attributes throughout. The WebSocket is named by host
    because older Safari releases do not match ws:// against 'self'.
    """
    ws_sources = ""
    if host and all(ch.isalnum() or ch in ".-:[]" for ch in host):
        ws_sources = f" ws://{host} wss://{host}"
    return (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        f"img-src 'self' data:; connect-src 'self'{ws_sources}; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )


@app.middleware("http")
async def add_dashboard_security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", dashboard_csp(request.headers.get("host")))
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.middleware("http")
async def enforce_dashboard_auth(request: Request, call_next):
    """Enforce fail-closed authentication on /api/* when remote or auth-required mode is active."""
    if not is_dashboard_auth_required():
        return await call_next(request)

    path = request.url.path
    if path in PUBLIC_DASHBOARD_PATHS or any(path.startswith(prefix) for prefix in PUBLIC_DASHBOARD_PREFIXES):
        return await call_next(request)

    if not has_valid_dashboard_auth_config():
        return JSONResponse(
            status_code=503,
            content={
                "detail": (
                    "Dashboard authentication is misconfigured for remote mode. "
                    f"Set SENTINEL_WEB_AUTH_TOKEN (>={MIN_DASHBOARD_TOKEN_LENGTH} chars) "
                    "or SENTINEL_JWT_SECRET / JWT_SECRET_KEY."
                )
            },
        )

    ok, reason = verify_dashboard_credential(
        auth_header=request.headers.get("authorization"),
        header_token=request.headers.get("x-sentinel-token"),
    )
    if not ok:
        return JSONResponse(
            status_code=401,
            content={"detail": reason},
            headers={"WWW-Authenticate": "Bearer"},
        )

    return await call_next(request)


@app.get("/health")
async def dashboard_health():
    """Health check endpoint for the local web dashboard."""
    return {
        "status": "healthy",
        "service": "sentinel-dashboard",
        "version": __version__,
        "auth_required": is_dashboard_auth_required(),
    }


# Static files
app.mount("/static", StaticFiles(directory="web/static"), name="static")

app.include_router(blueteam_router, prefix="/api/v1")
app.include_router(engagement_router, prefix="/api/v1")

# State management
scan_manager = ScanManager()


# ── Request models ──────────────────────────────────────────────────
class ScanRequest(BaseModel):
    url: str
    modules: list[str]
    auto: bool = False  # chain follow-on modules from what discovery finds


class AIReportRequest(BaseModel):
    scan_id: str
    report_type: str = "executive"
    language: str = "en"
    opt_in_external_ai: bool = False


class SettingsUpdate(BaseModel):
    timeout: int
    rate_limit: int
    concurrent_requests: int
    waf_evasion: bool | None = False
    ua_rotation: bool | None = True
    ssl_verification: bool | None = True


class NmapRequest(BaseModel):
    target: str
    profile: str = "quick"


class GobusterRequest(BaseModel):
    target: str
    wordlist: str | None = None
    extensions: str = "php,asp,aspx,jsp,html,js,txt"


class WordlistRequest(BaseModel):
    target: str
    min_length: int = 4
    max_length: int = 20


class NucleiRequest(BaseModel):
    target: str
    severity: str = "critical,high,medium,low"
    tags: str | None = None


class FFufRequest(BaseModel):
    target: str
    wordlist: str | None = None
    threads: int = 20


class PlaybookRunRequest(BaseModel):
    url: str
    scope: list[str] = []


# In-memory live status map for running/completed autonomous playbooks
playbook_runs: dict[str, dict[str, Any]] = {}


class LicenseActivateRequest(BaseModel):
    token: str


# ── Licensing ────────────────────────────────────────────────────────
@app.get("/api/license/status")
async def get_license_status():
    """Return current offensive license status (defensive/Blue Team modules are always free)."""
    return get_license_manager().get_status()


@app.post("/api/license/activate")
async def activate_license(request: LicenseActivateRequest):
    """Verify and activate an Ed25519-signed offensive license token."""
    try:
        info = get_license_manager().activate(request.token)
        return {"message": "Offensive license activated.", "license": info.to_dict(), "licensed": True}
    except LicenseError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc


@app.post("/api/license/deactivate")
async def deactivate_license():
    """Remove the locally stored offensive license token."""
    removed = get_license_manager().deactivate()
    return {"message": "Offensive license deactivated." if removed else "No stored license found.", "licensed": False}


# ── Core routes ──────────────────────────────────────────────────────
@app.get("/")
async def get():
    with open("web/index.html") as f:
        return HTMLResponse(content=f.read())


@app.get("/api/modules")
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
@app.get("/api/playbooks")
async def get_all_playbooks():
    from sentinel_dast.core.playbooks import list_playbooks

    items = list_playbooks(get_license_manager())
    return {"playbooks": items, "count": len(items)}


@app.get("/api/playbooks/runs/{run_id}")
async def get_playbook_run(run_id: str):
    run = playbook_runs.get(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    return run


@app.get("/api/playbooks/{playbook_id}")
async def get_single_playbook(playbook_id: str):
    from sentinel_dast.core.playbooks import get_playbook

    pb = get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")
    is_licensed = bool(get_license_manager().get_status().get("licensed"))
    return pb.to_dict(is_licensed=is_licensed)


@app.post("/api/playbooks/{playbook_id}/run")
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


async def _run_playbook_task(run_id: str, playbook_id: str, url: str, scope: list[str]) -> None:
    from sentinel_dast.core.playbooks import PlaybookRunner, get_playbook

    pb = get_playbook(playbook_id)
    runner = PlaybookRunner(config=scan_manager.config, license_manager=get_license_manager())

    async def on_event(ev: dict[str, Any]) -> None:
        if ev.get("type") == "playbook_start" and isinstance(ev.get("state"), dict):
            playbook_runs[run_id] = ev["state"]
        elif ev.get("type") in {"playbook_stage_start", "playbook_stage_complete"}:
            idx = ev.get("stage_index")
            if isinstance(idx, int) and run_id in playbook_runs and idx < len(playbook_runs[run_id]["stages"]):
                playbook_runs[run_id]["stages"][idx] = ev["stage"]
                playbook_runs[run_id]["status"] = "running"
                if "total_vulnerabilities" in ev:
                    playbook_runs[run_id]["total_vulnerabilities"] = ev["total_vulnerabilities"]
        await scan_manager.broadcast(ev)

    try:
        report = await runner.run(playbook_id, url, event_callback=on_event, run_id=run_id, scope_domains=scope)
        playbook_runs[run_id] = report
        scan_manager.save_scan_results(run_id, url, pb.all_modules if pb else [], report.get("results", []))
    except Exception as exc:
        if run_id in playbook_runs:
            playbook_runs[run_id]["status"] = "failed"
            playbook_runs[run_id]["error"] = str(exc)
        await scan_manager.broadcast({"type": "playbook_error", "run_id": run_id, "error": str(exc)})


# ── Scan templates ────────────────────────────────────────────────────
@app.get("/api/templates")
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


@app.get("/api/templates/{template_id}")
async def get_template_details(template_id: str):
    from sentinel_dast.core.scan_templates import get_template_manager

    manager = get_template_manager()
    template = manager.get_template_dict(template_id)
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")
    return template


@app.post("/api/scan/start/template/{template_id}")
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


@app.post("/api/scan/start")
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


# ── Settings ──────────────────────────────────────────────────────────
@app.get("/api/settings")
async def get_settings():
    return {
        "timeout": scan_manager.config.network.timeout,
        "rate_limit": scan_manager.config.network.rate_limit,
        "concurrent_requests": scan_manager.config.scanner.concurrent_requests,
        "waf_evasion": getattr(scan_manager.config.scanner, "enable_waf_bypass", False),
        "ua_rotation": getattr(scan_manager.config.scanner, "enable_ua_rotation", True),
        "ssl_verification": getattr(scan_manager.config.network, "verify_ssl", True),
        "ai_enabled": bool(os.getenv("GOOGLE_AI_API_KEY")),
    }


@app.post("/api/settings")
async def update_settings(settings: SettingsUpdate):
    from sentinel_dast.core.scanner_engine import ScannerEngine

    scan_manager.config.network.timeout = settings.timeout
    scan_manager.config.network.rate_limit = settings.rate_limit
    scan_manager.config.scanner.concurrent_requests = settings.concurrent_requests

    if settings.waf_evasion is not None and hasattr(scan_manager.config.scanner, "enable_waf_bypass"):
        scan_manager.config.scanner.enable_waf_bypass = settings.waf_evasion
    if settings.ua_rotation is not None and hasattr(scan_manager.config.scanner, "enable_ua_rotation"):
        scan_manager.config.scanner.enable_ua_rotation = settings.ua_rotation
    if settings.ssl_verification is not None and hasattr(scan_manager.config.network, "verify_ssl"):
        scan_manager.config.network.verify_ssl = settings.ssl_verification

    scan_manager.config.save()
    scan_manager.engine = ScannerEngine(scan_manager.config)
    return {"message": "Settings updated and engine re-initialized"}


# ── External tools ────────────────────────────────────────────────────
@app.get("/api/external-tools")
async def get_external_tools_status():
    from sentinel_dast.utils.command_runner import ExternalCommandRunner

    runner = ExternalCommandRunner()
    tools = runner.get_available_tools()
    return {"tools": tools, "available_count": sum(1 for v in tools.values() if v), "total_count": len(tools)}


@app.post("/api/tools/nmap")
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


@app.post("/api/tools/gobuster")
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


@app.post("/api/tools/nikto")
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


@app.post("/api/tools/wordlist")
async def generate_wordlist(request: WordlistRequest, background_tasks: BackgroundTasks):
    scan_id = f"wordlist_{uuid.uuid4().hex[:8]}"
    scan_manager.active_scans[scan_id] = {"status": "starting", "tool": "wordlist", "target": request.target}
    background_tasks.add_task(_run_tool_task, scan_id, "wordlist", request.target)
    return {"scan_id": scan_id, "message": "Wordlist generation started"}


@app.post("/api/tools/nuclei")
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


@app.post("/api/tools/ffuf")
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


@app.get("/api/tools/wordlists")
async def list_generated_wordlists():
    from pathlib import Path

    wordlist_dir = Path("output/wordlists")
    if not wordlist_dir.exists():
        return {"wordlists": []}

    wordlists = []
    for f in wordlist_dir.glob("*.txt"):
        wordlists.append({"name": f.name, "path": str(f), "size": f.stat().st_size, "lines": sum(1 for _ in f.open())})
    return {"wordlists": wordlists}


# ── Payloads ──────────────────────────────────────────────────────────
@app.get("/api/payloads")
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


@app.get("/api/programs")
async def list_programs():
    """Configured bug bounty programs (read from config/programs/*.yml)."""
    from sentinel_dast.core.programs import ProgramStore

    return [program.to_dict() for program in ProgramStore().load_all()]


@app.get("/api/programs/{program_id}/check")
async def check_program_scope(program_id: str, target: str):
    """Say whether a URL is inside a program's scope, and why."""
    from sentinel_dast.core.programs import ProgramError, ProgramStore

    try:
        program = ProgramStore().load(program_id)
    except ProgramError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    allowed, reason = program.allows(target)
    return {"program": program.id, "target": target, "in_scope": allowed, "reason": reason}


@app.get("/api/payloads/stats")
async def get_payload_stats():
    """Counts per category plus how many vectors have an automatic oracle."""
    from sentinel_dast.core.payload_library import get_payload_library

    return get_payload_library().stats()


@app.get("/api/payloads/suggest")
async def suggest_payloads(url: str):
    """Suggest relevant reference test categories based on query parameter names in a URL."""
    from sentinel_dast.core.payload_manager import PayloadManager

    pm = PayloadManager()
    matches = pm.suggest_payloads_for_url(url)
    return {"url": url, "count": len(matches), "suggestions": matches}


@app.get("/api/payloads/{payload_id}/guide")
async def get_payload_guide(payload_id: str):
    from sentinel_dast.core.payload_manager import PayloadManager

    pm = PayloadManager()
    guide = pm.get_attack_guide(payload_id)
    if not guide:
        raise HTTPException(status_code=404, detail="Payload not found")
    return guide


# ── Scan history ──────────────────────────────────────────────────────
@app.get("/api/scans/history")
async def get_scan_history(limit: int = 50):
    scans = scan_manager.get_recent_scans(limit)
    return {"scans": scans, "count": len(scans)}


@app.get("/api/scans/{scan_id}")
async def get_scan_details(scan_id: str):
    scan = scan_manager.get_scan_results(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    if scan_manager.store.delete_scan(scan_id):
        scan_manager.last_scan_results.pop(scan_id, None)
        return {"message": "Scan deleted successfully"}
    raise HTTPException(status_code=404, detail="Scan not found")


@app.get("/api/scans/diff/{baseline_id}/{current_id}")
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


@app.get("/api/scans/{scan_id}/export")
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


# ── AI narrator ───────────────────────────────────────────────────────
@app.get("/api/ai/status")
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


@app.post("/api/ai/generate")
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


@app.get("/api/poc/{scan_id}/{vuln_index}")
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


@app.get("/api/cvss/{vuln_type}")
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


# ── WebSocket ─────────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    if not is_dashboard_auth_required():
        # Browsers always send Origin on a WebSocket handshake; any page could
        # otherwise open this socket and read every scan result broadcast.
        reason = check_local_browser_request(
            "WEBSOCKET",
            websocket.headers.get("host"),
            websocket.headers.get("origin"),
            websocket.headers.get("sec-fetch-site"),
        )
        if reason:
            await websocket.close(code=1008, reason=reason)
            return
    if is_dashboard_auth_required():
        if not has_valid_dashboard_auth_config():
            await websocket.close(code=1011, reason="Dashboard auth misconfigured")
            return
        ok, _ = verify_dashboard_credential(
            auth_header=websocket.headers.get("authorization"),
            query_token=websocket.query_params.get("token"),
            header_token=websocket.headers.get("x-sentinel-token"),
        )
        if not ok:
            await websocket.close(code=1008, reason="Unauthorized")
            return

    await websocket.accept()
    scan_manager.connected_clients.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in scan_manager.connected_clients:
            scan_manager.connected_clients.remove(websocket)


# ── Background tasks ─────────────────────────────────────────────────
async def run_scan_task(scan_id: str, url: str, modules: list[str], auto: bool = False) -> None:
    """Execute a vulnerability scan in the background."""
    if scan_id in scan_manager.active_scans:
        scan_manager.active_scans[scan_id]["status"] = "running"
    try:

        async def module_result_callback(r: Any) -> None:
            vulns = []
            for v in r.vulnerabilities:
                vulns.append(
                    {
                        "title": v.get("title", "Unknown Issue"),
                        "severity": v.get("severity", "info"),
                        "description": v.get("description", ""),
                        "remediation": v.get("remediation", ""),
                        "evidence": v.get("evidence", {}),
                        "type": v.get("type", "unknown"),
                        "cvss_score": v.get("cvss_score", 0),
                        "cvss_vector": v.get("cvss_vector", ""),
                        "cwe_id": v.get("cwe_id", ""),
                        "confidence": v.get("confidence", "firm"),
                    }
                )
            await scan_manager.broadcast(
                {
                    "type": "module_result",
                    "scan_id": scan_id,
                    "module": r.module_name,
                    "status": r.status,
                    "vulnerabilities": vulns,
                }
            )

        results = await scan_manager.engine.scan_target(
            url,
            modules,
            progress_callback=lambda m, s, p: asyncio.create_task(
                scan_manager.broadcast(
                    {"type": "progress", "scan_id": scan_id, "module": m, "status": s, "percentage": p}
                )
            ),
            result_callback=module_result_callback,
            auto=auto,
        )

        await scan_manager.broadcast(
            {
                "type": "progress",
                "scan_id": scan_id,
                "module": "ChainAnalyzer",
                "status": "Running post-scan correlation analysis...",
                "percentage": 95,
            }
        )

        final_results = []
        for r in results:
            vulns = []
            for v in r.vulnerabilities:
                vulns.append(
                    {
                        "title": v.get("title", "Unknown Issue"),
                        "severity": v.get("severity", "info"),
                        "description": v.get("description", ""),
                        "remediation": v.get("remediation", ""),
                        "evidence": v.get("evidence", {}),
                        "type": v.get("type", "unknown"),
                        "cvss_score": v.get("cvss_score", 0),
                        "cvss_vector": v.get("cvss_vector", ""),
                        "cwe_id": v.get("cwe_id", ""),
                        "confidence": v.get("confidence", "firm"),
                    }
                )
            final_results.append({"module": r.module_name, "status": r.status, "vulnerabilities": vulns})

        scan_manager.save_scan_results(scan_id, url, modules, final_results)
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "completed"
            scan_manager.active_scans[scan_id]["progress"] = 100
            scan_manager.active_scans[scan_id]["results"] = final_results

        # ── Alerting: push serious findings out (webhook + Blue Team incidents) ──
        try:
            from sentinel_dast.core.alerting import classify_alerts, dispatch_alerts
            from sentinel_dast.core.cve import cve_alerts_from_results

            alerts = classify_alerts(results, url)
            alerts.extend(await cve_alerts_from_results(results, url))
            if alerts:
                dispatch_summary = await dispatch_alerts(alerts, scan_id=scan_id)
                await scan_manager.broadcast(
                    {
                        "type": "alerts",
                        "scan_id": scan_id,
                        "count": len(alerts),
                        "alerts": [a.to_dict() for a in alerts],
                        "dispatch": dispatch_summary,
                    }
                )
        except Exception as alert_error:
            logger.warning(f"Alerting step failed: {alert_error}")

        from sentinel_dast.reporting.ai_narrator import is_external_ai_opt_in_enabled

        await scan_manager.broadcast(
            {
                "type": "complete",
                "scan_id": scan_id,
                "results": final_results,
                "summary": scan_manager.engine.get_scan_summary(),
                "ai_available": bool(os.getenv("GOOGLE_AI_API_KEY")) and is_external_ai_opt_in_enabled(),
            }
        )

    except Exception as e:
        import traceback

        traceback.print_exc()
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "failed"
            scan_manager.active_scans[scan_id]["error"] = str(e)
        await scan_manager.broadcast({"type": "error", "scan_id": scan_id, "message": str(e)})


WORDLIST_ROOTS = ("wordlists", "output/wordlists")


def resolve_tool_wordlist(name: str) -> str | None:
    """Resolve a user-supplied wordlist to a .txt file under the bundled or generated wordlist folders.

    The path is handed to ffuf, which sends each line to the target; an
    arbitrary path would let a dashboard user stream any local file there.
    """
    from pathlib import Path

    candidate = Path(name)
    for root in WORDLIST_ROOTS:
        base = Path(root).resolve()
        for path in (candidate, base / candidate.name):
            resolved = path.resolve() if path.is_absolute() else (Path.cwd() / path).resolve()
            if resolved.suffix == ".txt" and resolved.is_file() and resolved.is_relative_to(base):
                return str(resolved)
    return None


async def _run_tool_task(
    scan_id: str, tool: str, target: str, profile: str = "quick", options: dict[str, Any] | None = None
) -> None:
    """Run an external tool scan in the background."""
    options = options or {}
    try:
        from sentinel_dast.core.config import Config
        from sentinel_dast.core.http_client import HTTPClient

        config = Config()
        http_client = HTTPClient(config.network)

        scanner_class = None
        if tool == "nmap":
            from sentinel_dast.modules.nmap_scanner import NmapScanner

            scanner_class = NmapScanner
        elif tool == "gobuster":
            from sentinel_dast.modules.gobuster_scanner import GobusterScanner

            scanner_class = GobusterScanner
        elif tool == "nikto":
            from sentinel_dast.modules.nikto_scanner import NiktoScanner

            scanner_class = NiktoScanner
        elif tool == "wordlist":
            from sentinel_dast.modules.wordlist_builder import WordlistBuilder

            scanner_class = WordlistBuilder
        elif tool == "nuclei":
            from sentinel_dast.modules.nuclei_scanner import NucleiScanner

            scanner_class = NucleiScanner
        elif tool == "ffuf":
            from sentinel_dast.modules.ffuf_scanner import FFufScanner

            scanner_class = FFufScanner

        if scanner_class:
            # Requests made through the shared client stay on the target host,
            # same as a regular scan.
            bind_url = target if "://" in target else f"https://{target}"
            http_client.bind_scope(bind_url)
            await http_client.start()
            scanner: Any = scanner_class(config, http_client)
            if tool == "nmap":
                result = await scanner.scan(target, profile=profile)
            elif tool == "nuclei":
                result = await scanner.scan(
                    target, severity=profile or "critical,high,medium,low", tags=options.get("tags") or None
                )
            elif tool == "ffuf":
                result = await scanner.scan(
                    target, wordlist=options.get("wordlist"), threads=int(options.get("threads") or 20)
                )
            else:
                result = await scanner.scan(target)
            await http_client.close()

            if scan_id in scan_manager.active_scans:
                scan_manager.active_scans[scan_id]["status"] = "completed"
            await scan_manager.broadcast({"type": "tool_complete", "scan_id": scan_id, "tool": tool, "result": result})
    except Exception as e:
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "failed"
        await scan_manager.broadcast({"type": "tool_error", "scan_id": scan_id, "tool": tool, "error": str(e)})


async def _generate_ai_report_task(
    scan_id: str,
    scan_results: dict,
    report_type: str,
    language: str,
    allow_external_ai: bool = False,
) -> None:
    """Generate AI-powered report in background using allowlisted, sanitized scan summaries."""
    try:
        from sentinel_dast.reporting.ai_narrator import AINarrator, AIProvider, NarratorConfig

        config = NarratorConfig(
            provider=AIProvider.GEMINI,
            api_key=os.getenv("GOOGLE_AI_API_KEY"),
            model=os.getenv("AI_MODEL", "models/gemini-2.5-flash"),
            language=language,
            allow_external_ai=allow_external_ai,
        )

        narrator = AINarrator(config)
        await narrator.initialize()

        if report_type == "executive":
            report = await narrator.generate_executive_summary(scan_results)
            report_data = {"executive_summary": report}
        elif report_type == "technical":
            report = await narrator.generate_technical_report(scan_results)
            report_data = {"technical_report": report}
        elif report_type == "risk":
            report = await narrator.generate_risk_narrative(scan_results)
            report_data = {"risk_narrative": report}
        else:
            report_data = await narrator.generate_full_report(scan_results)

        await scan_manager.broadcast(
            {
                "type": "ai_report",
                "scan_id": scan_id,
                "report_type": report_type,
                "data": report_data,
                "status": "complete",
            }
        )
    except Exception as e:
        import traceback

        traceback.print_exc()
        await scan_manager.broadcast({"type": "ai_report", "scan_id": scan_id, "status": "error", "message": str(e)})


@app.get("/api/mitre/matrix")
async def get_mitre_matrix():
    """Return MITRE ATT&CK tactic/technique coverage aggregated from persisted scans.

    Each tactic carries the techniques the stored findings map to, in the same
    shape as the enterprise ``/api/v1/threats/mitre-matrix`` heatmap, so the
    ATT&CK map page works against the local dashboard too.
    """
    from sentinel_dast.reporting.mitre_attack_mapper import TACTICS, VULN_TO_TECHNIQUE

    scans = scan_manager.get_recent_scans(limit=100)
    technique_hits: dict[str, int] = {}
    technique_info: dict[str, dict[str, str]] = {}
    for scan in scans:
        for mod in scan.get("results", []) or []:
            for v in mod.get("vulnerabilities", []) or []:
                vtype = str(v.get("type") or "").lower().strip()
                for tech in VULN_TO_TECHNIQUE.get(vtype) or []:
                    tid = str(tech.get("id") or "") if isinstance(tech, dict) else str(tech)
                    if not tid:
                        continue
                    technique_hits[tid] = technique_hits.get(tid, 0) + 1
                    if isinstance(tech, dict):
                        technique_info.setdefault(
                            tid, {"name": str(tech.get("name") or tid), "tactic": str(tech.get("tactic") or "")}
                        )

    tactics_list = []
    for tactic_id, tactic_info in TACTICS.items():
        name = tactic_info["name"] if isinstance(tactic_info, dict) else str(tactic_info)
        techniques = [
            {"id": tid, "name": info["name"], "count": technique_hits[tid]}
            for tid, info in sorted(technique_info.items())
            if info["tactic"] == tactic_id
        ]
        tactics_list.append({"id": tactic_id, "name": name, "techniques": techniques})

    return {
        "tactics": tactics_list,
        "mapped_vuln_types": len(VULN_TO_TECHNIQUE),
        "technique_hits": technique_hits,
        "total_hits": sum(technique_hits.values()),
        "total_techniques_covered": len(technique_hits),
        "scans_analyzed": len(scans),
    }


# ── Red Team Campaign Dashboard ──────────────────────────────────────
@app.get("/campaigns")
async def campaigns_page():
    """Campaign dashboard page."""
    try:
        with open("web/campaigns.html") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Campaign dashboard not found</h1>", status_code=404)


@app.get("/attack-map")
async def attack_map_page():
    """MITRE ATT&CK heatmap page."""
    try:
        with open("web/attack_map.html") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Attack map not found</h1>", status_code=404)
