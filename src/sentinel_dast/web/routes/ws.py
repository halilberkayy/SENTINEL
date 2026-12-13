"""WebSocket channel for live scan progress."""

import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..security import (
    check_local_browser_request,
    consume_ws_ticket,
    has_valid_dashboard_auth_config,
    is_dashboard_auth_required,
    issue_ws_ticket,
    verify_dashboard_credential,
)
from ..state import scan_manager

logger = logging.getLogger(__name__)

router = APIRouter()


# ── WebSocket ─────────────────────────────────────────────────────────
@router.post("/api/ws/ticket")
async def create_ws_ticket() -> dict[str, str | int]:
    """One-time WebSocket ticket. In remote mode the auth middleware guards this like any /api route."""
    ticket, ttl = issue_ws_ticket()
    return {"ticket": ticket, "expires_in": ttl}


@router.websocket("/ws")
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
        ok = consume_ws_ticket(websocket.query_params.get("ticket"))
        if not ok:
            query_token = websocket.query_params.get("token")
            ok, _ = verify_dashboard_credential(
                auth_header=websocket.headers.get("authorization"),
                query_token=query_token,
                header_token=websocket.headers.get("x-sentinel-token"),
            )
            if ok and query_token and not websocket.headers.get("authorization"):
                logger.warning(
                    "WebSocket authenticated with ?token=; the token ends up in access logs. "
                    "Fetch a one-time ticket from POST /api/ws/ticket and connect with ?ticket= instead."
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
