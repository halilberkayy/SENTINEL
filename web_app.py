"""
SENTINEL - Local Web Console Entry Point.

Binds strictly to loopback (127.0.0.1) by default. Remote binding requires
explicit opt-in (--allow-remote or SENTINEL_WEB_ALLOW_REMOTE=true) AND a
configured authentication secret (SENTINEL_WEB_AUTH_TOKEN >= 24 chars or
SENTINEL_JWT_SECRET / JWT_SECRET_KEY), failing closed otherwise.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Make the sentinel_dast package (src layout) importable
sys.path.insert(0, str(Path(__file__).parent / "src"))

from sentinel_dast.web.app import app, validate_dashboard_remote_auth  # noqa: E402, F401

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_host(host: str) -> bool:
    """Return True when the bind address is strictly loopback."""
    normalized = host.strip().lower().strip("[]")
    return normalized in LOOPBACK_HOSTS


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def resolve_dashboard_bind(
    host: str | None = None,
    port: int | None = None,
    allow_remote: bool | None = None,
) -> tuple[str, int]:
    """Resolve and validate the dashboard bind host/port, failing closed on unauthenticated remote binds."""
    resolved_host = (host if host is not None else os.getenv("SENTINEL_WEB_HOST", "127.0.0.1")).strip() or "127.0.0.1"
    resolved_port = int(port if port is not None else os.getenv("SENTINEL_WEB_PORT", "8000"))
    remote_opt_in = allow_remote if allow_remote is not None else _env_truthy("SENTINEL_WEB_ALLOW_REMOTE")

    if not is_loopback_host(resolved_host):
        if not remote_opt_in:
            raise RuntimeError(
                f"Refusing to bind local dashboard to non-loopback host '{resolved_host}'. "
                "Bind to 127.0.0.1 for local use, or pass --allow-remote (or set "
                "SENTINEL_WEB_ALLOW_REMOTE=true) together with SENTINEL_WEB_AUTH_TOKEN "
                "or SENTINEL_JWT_SECRET."
            )
        validate_dashboard_remote_auth()

    return resolved_host, resolved_port


def main(argv: list[str] | None = None) -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="Start the SENTINEL local web dashboard.")
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (default: SENTINEL_WEB_HOST or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: SENTINEL_WEB_PORT or 8000).",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        default=None,
        help="Explicitly allow non-loopback binding (requires SENTINEL_WEB_AUTH_TOKEN or SENTINEL_JWT_SECRET).",
    )
    args = parser.parse_args(argv)

    if args.allow_remote:
        os.environ["SENTINEL_WEB_ALLOW_REMOTE"] = "true"

    host, port = resolve_dashboard_bind(host=args.host, port=args.port, allow_remote=args.allow_remote)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
