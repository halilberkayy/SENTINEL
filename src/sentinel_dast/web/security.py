"""Dashboard access control: token/JWT auth, the local-mode Host/Origin guard and security headers.

The middleware functions here are registered on the app in ``sentinel_dast.web.app``.
"""

import hmac
import logging
import os
from collections.abc import Awaitable, Callable

from fastapi import Request
from fastapi.responses import JSONResponse, Response

from sentinel_dast.core.security.auth import AuthenticationManager

logger = logging.getLogger(__name__)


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


async def add_dashboard_security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", dashboard_csp(request.headers.get("host")))
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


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


# ── WebSocket tickets ─────────────────────────────────────────────────
# Browsers cannot set headers on a WebSocket handshake, so remote clients used
# to pass the long-lived dashboard token as ?token=, where it lands in proxy and
# access logs. A ticket is fetched with the token in a header, lives 30 seconds
# and works once, so a logged URL is useless.
WS_TICKET_TTL_SECONDS = 30
_MAX_OUTSTANDING_TICKETS = 1000
_ws_tickets: dict[str, float] = {}


def issue_ws_ticket(now: float | None = None) -> tuple[str, int]:
    """Mint a single-use WebSocket ticket. Returns ``(ticket, ttl_seconds)``."""
    import secrets
    import time

    now = time.monotonic() if now is None else now
    for ticket, expires in list(_ws_tickets.items()):
        if expires <= now:
            _ws_tickets.pop(ticket, None)
    if len(_ws_tickets) >= _MAX_OUTSTANDING_TICKETS:
        # Drop the oldest so a client looping on the endpoint cannot grow memory.
        _ws_tickets.pop(min(_ws_tickets, key=_ws_tickets.__getitem__), None)
    ticket = secrets.token_urlsafe(32)
    _ws_tickets[ticket] = now + WS_TICKET_TTL_SECONDS
    return ticket, WS_TICKET_TTL_SECONDS


def consume_ws_ticket(ticket: str | None, now: float | None = None) -> bool:
    """True if ``ticket`` was issued, has not expired and was not used before."""
    import time

    if not ticket:
        return False
    expires = _ws_tickets.pop(ticket, None)
    if expires is None:
        return False
    now = time.monotonic() if now is None else now
    return expires > now
