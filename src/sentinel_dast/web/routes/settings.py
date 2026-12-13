"""Dashboard settings (AI provider keys and defaults)."""

import logging
import os

from fastapi import APIRouter

from ..schemas import (
    SettingsUpdate,
)
from ..state import scan_manager

logger = logging.getLogger(__name__)

router = APIRouter()


# ── Settings ──────────────────────────────────────────────────────────
@router.get("/api/settings")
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


@router.post("/api/settings")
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
