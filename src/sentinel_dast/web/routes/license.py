"""License status, activation and removal."""

import logging

from fastapi import APIRouter, HTTPException

from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.security.licensing import get_license_manager

from ..schemas import (
    LicenseActivateRequest,
)

logger = logging.getLogger(__name__)

router = APIRouter()


# ── Licensing ────────────────────────────────────────────────────────
@router.get("/api/license/status")
async def get_license_status():
    """Return current offensive license status (defensive/Blue Team modules are always free)."""
    return get_license_manager().get_status()


@router.post("/api/license/activate")
async def activate_license(request: LicenseActivateRequest):
    """Verify and activate an Ed25519-signed offensive license token."""
    try:
        info = get_license_manager().activate(request.token)
        return {"message": "Offensive license activated.", "license": info.to_dict(), "licensed": True}
    except LicenseError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc


@router.post("/api/license/deactivate")
async def deactivate_license():
    """Remove the locally stored offensive license token."""
    removed = get_license_manager().deactivate()
    return {"message": "Offensive license deactivated." if removed else "No stored license found.", "licensed": False}
