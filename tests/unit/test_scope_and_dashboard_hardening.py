"""Regression tests for the scope lock, the local dashboard guard and the API auth status codes.

Each test pins one defect found in review:
- redirects left the bound scope and carried session cookies / auth headers along;
- bug bounty exclusions filtered findings but not traffic;
- a domain-restricted license did not cover ``--scope`` domains;
- the tokenless dashboard accepted foreign Host/Origin headers (DNS rebinding, CSRF, WS hijack);
- the API answered a missing token with 500 instead of 401.
"""

from __future__ import annotations

import pytest
from aiohttp import web
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_dast.core.config import Config
from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.http_client import HTTPClient
from sentinel_dast.core.programs import program_from_dict
from sentinel_dast.core.scanner_engine import ScannerEngine
from sentinel_dast.core.security.licensing import LicenseManager, generate_keypair, issue_license

# ── Helpers ─────────────────────────────────────────────────────────


async def _serve(app: web.Application) -> tuple[web.AppRunner, int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, port


def _client() -> HTTPClient:
    cfg = Config().network
    cfg.max_retries = 0
    cfg.rate_limit = 0
    return HTTPClient(cfg)


class _Sink:
    """Second server standing in for a host the scan must not reach."""

    def __init__(self) -> None:
        self.hits: list[dict[str, str | None]] = []

    async def handler(self, request: web.Request) -> web.Response:
        self.hits.append(
            {
                "cookie": request.headers.get("Cookie"),
                "api_key": request.headers.get("X-Api-Key"),
                "method": request.method,
            }
        )
        return web.Response(text="sink")


# ── Redirect scope lock ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_redirect_to_off_scope_host_is_not_followed() -> None:
    sink = _Sink()
    sink_app = web.Application()
    sink_app.router.add_get("/steal", sink.handler)
    sink_runner, sink_port = await _serve(sink_app)

    async def bounce(_: web.Request) -> web.Response:
        raise web.HTTPFound(f"http://localhost:{sink_port}/steal")

    target_app = web.Application()
    target_app.router.add_get("/", bounce)
    target_runner, target_port = await _serve(target_app)

    client = _client()
    client.bind_scope(f"http://127.0.0.1:{target_port}/")
    client.set_auth_headers({"X-Api-Key": "SECRET"}, {"session": "abc"})
    try:
        response = await client.get(f"http://127.0.0.1:{target_port}/")
    finally:
        await client.close()
        await target_runner.cleanup()
        await sink_runner.cleanup()

    assert response is not None and response.status == 302
    assert sink.hits == []


@pytest.mark.asyncio
async def test_cross_host_redirect_inside_scope_drops_credentials() -> None:
    sink = _Sink()
    sink_app = web.Application()
    sink_app.router.add_get("/landing", sink.handler)
    sink_runner, sink_port = await _serve(sink_app)

    async def bounce(_: web.Request) -> web.Response:
        raise web.HTTPFound(f"http://localhost:{sink_port}/landing")

    target_app = web.Application()
    target_app.router.add_get("/", bounce)
    target_runner, target_port = await _serve(target_app)

    client = _client()
    client.bind_scope(f"http://127.0.0.1:{target_port}/", ["localhost"])
    client.set_auth_headers({"X-Api-Key": "SECRET"}, {"session": "abc"})
    try:
        response = await client.get(f"http://127.0.0.1:{target_port}/")
    finally:
        await client.close()
        await target_runner.cleanup()
        await sink_runner.cleanup()

    assert response is not None and response.status == 200
    assert len(sink.hits) == 1
    assert sink.hits[0]["cookie"] is None
    assert sink.hits[0]["api_key"] is None


@pytest.mark.asyncio
async def test_same_host_redirect_keeps_credentials_and_303_becomes_get() -> None:
    seen: list[dict[str, str | None]] = []

    async def submit(_: web.Request) -> web.Response:
        raise web.HTTPSeeOther("/done")

    async def done(request: web.Request) -> web.Response:
        seen.append({"method": request.method, "cookie": request.headers.get("Cookie")})
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_post("/submit", submit)
    app.router.add_get("/done", done)
    runner, port = await _serve(app)

    client = _client()
    client.bind_scope(f"http://127.0.0.1:{port}/")
    client.set_auth_headers({}, {"session": "abc"})
    try:
        response = await client.post(f"http://127.0.0.1:{port}/submit", data={"a": "1"})
    finally:
        await client.close()
        await runner.cleanup()

    assert response is not None and response.status == 200
    assert str(response.url).endswith("/done")
    assert seen == [{"method": "GET", "cookie": "session=abc"}]


@pytest.mark.asyncio
async def test_allow_redirects_false_returns_the_redirect() -> None:
    async def bounce(_: web.Request) -> web.Response:
        raise web.HTTPFound("/elsewhere")

    app = web.Application()
    app.router.add_get("/", bounce)
    runner, port = await _serve(app)

    client = _client()
    client.bind_scope(f"http://127.0.0.1:{port}/")
    try:
        response = await client.get(f"http://127.0.0.1:{port}/", allow_redirects=False)
    finally:
        await client.close()
        await runner.cleanup()

    assert response is not None and response.status == 302


# ── Program exclusions reach the HTTP client ────────────────────────


def _program():
    return program_from_dict(
        {
            "id": "acme",
            "name": "Acme",
            "scope": {"wildcards": ["*.acme.example"]},
            "exclusions": ["status.acme.example"],
        }
    )


@pytest.mark.asyncio
async def test_program_exclusion_blocks_traffic_not_just_findings() -> None:
    program = _program()
    client = _client()
    client.bind_scope("https://app.acme.example/", program.scope_domains_for_scanner())
    client.restrict_scope(lambda host: program.allows(host)[0])

    assert client.is_in_scope("https://app.acme.example/login")
    assert client.is_in_scope("https://api.acme.example/v1")
    assert not client.is_in_scope("https://status.acme.example/")

    assert await client.get("https://status.acme.example/") is None
    assert client.request_count == 0


def test_bind_scope_resets_a_previous_filter() -> None:
    client = _client()
    client.bind_scope("https://a.example/")
    client.restrict_scope(lambda host: False)
    assert not client.is_in_scope("https://a.example/")
    client.bind_scope("https://a.example/")
    assert client.is_in_scope("https://a.example/")


def test_broken_scope_filter_fails_closed() -> None:
    def broken(host: str) -> bool:
        raise RuntimeError("boom")

    client = _client()
    client.bind_scope("https://a.example/")
    client.restrict_scope(broken)
    assert not client.is_in_scope("https://a.example/")


# ── Domain-restricted license must cover --scope domains ────────────


def _restricted_manager(domains: list[str]) -> LicenseManager:
    priv, pub = generate_keypair()
    token = issue_license(priv, "Tester", "t@example.com", "Org", expires_days=5, allowed_domains=domains)
    return LicenseManager(public_key_pem=pub, license_token=token)


def test_license_scope_domain_must_be_covered_by_a_wildcard() -> None:
    engine = ScannerEngine(Config(), license_manager=_restricted_manager(["app.example.com"]))
    engine.scope_domains = ["example.com"]
    with pytest.raises(LicenseError, match="does not cover scope domain"):
        engine._require_license(["sqli_scanner"], "https://app.example.com/")


def test_license_wildcard_covers_scope_domain() -> None:
    engine = ScannerEngine(Config(), license_manager=_restricted_manager(["*.example.com"]))
    engine.scope_domains = ["*.example.com", "api.example.com"]
    engine._require_license(["sqli_scanner"], "https://app.example.com/")


def test_passive_modules_need_no_license_whatever_the_scope() -> None:
    engine = ScannerEngine(Config(), license_manager=_restricted_manager(["app.example.com"]))
    engine.scope_domains = ["other.example"]
    engine._require_license(["headers_scanner"], "https://app.example.com/")


# ── Local dashboard: Host / Origin guard, CSP, wordlist paths ───────


@pytest.fixture
def local_dashboard(monkeypatch: pytest.MonkeyPatch, tmp_path):
    for name in (
        "SENTINEL_WEB_AUTH_TOKEN",
        "SENTINEL_WEB_ALLOW_REMOTE",
        "SENTINEL_WEB_REQUIRE_AUTH",
        "SENTINEL_JWT_SECRET",
        "JWT_SECRET_KEY",
        "SENTINEL_WEB_ALLOWED_HOSTS",
    ):
        monkeypatch.delenv(name, raising=False)
    from sentinel_dast.web.app import app

    return TestClient(app, base_url="http://127.0.0.1:8000")


def test_dashboard_refuses_foreign_host_header(local_dashboard: TestClient) -> None:
    assert local_dashboard.get("/api/scans/history").status_code == 200
    rebound = local_dashboard.get("/api/scans/history", headers={"Host": "rebind.attacker.example"})
    assert rebound.status_code == 403


def test_dashboard_extra_allowed_hosts(local_dashboard: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_WEB_ALLOWED_HOSTS", "sentinel.internal")
    assert local_dashboard.get("/api/scans/history", headers={"Host": "sentinel.internal:8000"}).status_code == 200


def test_dashboard_refuses_cross_site_state_change(local_dashboard: TestClient) -> None:
    cross = local_dashboard.post("/api/license/deactivate", headers={"Origin": "https://attacker.example"})
    assert cross.status_code == 403
    fetch_site = local_dashboard.post("/api/license/deactivate", headers={"Sec-Fetch-Site": "cross-site"})
    assert fetch_site.status_code == 403
    same = local_dashboard.post("/api/license/deactivate", headers={"Origin": "http://127.0.0.1:8000"})
    assert same.status_code == 200


def test_dashboard_websocket_rejects_foreign_origin(local_dashboard: TestClient) -> None:
    # websocket_connect defaults to ws://testserver, so name the local host explicitly.
    ws_url = "ws://127.0.0.1:8000/ws"
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with local_dashboard.websocket_connect(ws_url, headers={"Origin": "https://attacker.example"}):
            pass
    assert exc_info.value.code == 1008
    with local_dashboard.websocket_connect(ws_url, headers={"Origin": "http://localhost:8000"}):
        pass


def test_dashboard_sends_strict_csp(local_dashboard: TestClient) -> None:
    csp = local_dashboard.get("/health").headers["content-security-policy"]
    assert "script-src 'self';" in csp
    assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
    assert "frame-ancestors 'none'" in csp
    assert "ws://127.0.0.1:8000" in csp


def test_dashboard_pages_have_no_inline_script() -> None:
    import re
    from pathlib import Path

    for page in ("web/index.html", "web/campaigns.html", "web/attack_map.html"):
        html = Path(page).read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), page
        assert not re.search(r"\son[a-z]+=", html), page
    js = Path("web/static/js/main.js").read_text(encoding="utf-8")
    assert "onclick=" not in js


def test_ffuf_wordlist_is_confined_to_wordlist_folders() -> None:
    from sentinel_dast.web.app import resolve_tool_wordlist

    assert resolve_tool_wordlist("wordlists/directories.txt")
    assert resolve_tool_wordlist("directories.txt")
    assert resolve_tool_wordlist("/etc/passwd") is None
    assert resolve_tool_wordlist("../../etc/hosts") is None
    assert resolve_tool_wordlist("wordlists/../pyproject.toml") is None


# ── REST API answers auth failures with 401 ─────────────────────────


def test_api_missing_or_bad_token_is_401_not_500() -> None:
    from sentinel_dast.api.app import app

    client = TestClient(app, raise_server_exceptions=False)
    missing = client.get("/api/v1/scans")
    assert missing.status_code == 401
    assert missing.headers.get("www-authenticate") == "Bearer"
    bad = client.get("/api/v1/scans", headers={"Authorization": "Bearer not-a-token"})
    assert bad.status_code == 401


# ── Rate limiter memory bound ───────────────────────────────────────


def test_rate_limiter_prunes_refilled_buckets(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import MagicMock

    from sentinel_dast.api.middleware.rate_limit import RateLimitMiddleware

    mw = RateLimitMiddleware(app=MagicMock())
    monkeypatch.setattr(RateLimitMiddleware, "MAX_TRACKED_CLIENTS", 3)
    for i in range(3):
        mw._get_bucket(f"10.0.0.{i}")
    mw.buckets["10.0.0.0"].tokens = 0  # recently drained: must survive
    for bucket in list(mw.buckets.values())[1:]:
        bucket.last_refill -= 3600
    mw._get_bucket("10.0.0.99")
    assert set(mw.buckets) == {"10.0.0.0", "10.0.0.99"}


# ── MITRE matrix on the local dashboard ─────────────────────────────


def test_dashboard_mitre_matrix_counts_mapped_findings(
    local_dashboard: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib

    web = importlib.import_module("sentinel_dast.web.app")
    history = [{"results": [{"vulnerabilities": [{"type": "xss"}, {"type": "xss"}, {"type": "unmapped"}]}]}]
    monkeypatch.setattr(web.scan_manager, "get_recent_scans", lambda limit=100: history)

    response = local_dashboard.get("/api/mitre/matrix")
    assert response.status_code == 200
    data = response.json()
    assert data["technique_hits"]["T1189"] == 2
    assert data["total_techniques_covered"] >= 1
    initial_access = next(t for t in data["tactics"] if t["id"] == "TA0001")
    assert {"id": "T1189", "name": "Drive-by Compromise", "count": 2} in initial_access["techniques"]


# ── apex <-> www canonical redirect stays working ───────────────────


class _FakeResponse:
    def __init__(self, url: str, status: int, location: str | None = None) -> None:
        from yarl import URL

        self.url = URL(url)
        self.status = status
        self.headers = {"Location": location} if location else {}

    async def read(self) -> bytes:
        return b""

    async def __aenter__(self) -> _FakeResponse:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class _FakeSession:
    """Answers from a {url: (status, location)} map and records what was sent."""

    def __init__(self, routes: dict[str, tuple[int, str | None]]) -> None:
        self.routes = routes
        self.sent: list[tuple[str, dict]] = []

    def request(self, method: str, url: str, **kwargs: object) -> _FakeResponse:
        self.sent.append((url, dict(kwargs.get("headers") or {})))  # type: ignore[call-overload]
        status, location = self.routes.get(url, (404, None))
        return _FakeResponse(url, status, location)

    async def close(self) -> None:
        return None


@pytest.mark.asyncio
async def test_apex_to_www_redirect_is_followed_with_credentials() -> None:
    client = _client()
    client.bind_scope("https://example.com/")
    client.set_auth_headers({"X-Api-Key": "SECRET"}, {"session": "abc"})
    client.session = _FakeSession(  # type: ignore[assignment]
        {
            "https://example.com/": (301, "https://www.example.com/"),
            "https://www.example.com/": (200, None),
            "https://www.example.com/login": (200, None),
        }
    )

    response = await client.get("https://example.com/")
    assert response is not None and response.status == 200
    sent_to_www = client.session.sent[1]  # type: ignore[attr-defined]
    assert sent_to_www[0] == "https://www.example.com/"
    assert sent_to_www[1].get("Cookie") == "session=abc"
    assert sent_to_www[1].get("X-Api-Key") == "SECRET"

    # Links built from the final URL keep working afterwards.
    assert client.is_in_scope("https://www.example.com/login")
    assert (await client.get("https://www.example.com/login")) is not None


@pytest.mark.asyncio
async def test_redirect_to_other_domain_still_stops() -> None:
    client = _client()
    client.bind_scope("https://example.com/")
    client.session = _FakeSession({"https://example.com/": (302, "https://example.co.uk/")})  # type: ignore[assignment]
    response = await client.get("https://example.com/")
    assert response is not None and response.status == 302
    assert len(client.session.sent) == 1  # type: ignore[attr-defined]
    assert not client.is_in_scope("https://example.co.uk/")


@pytest.mark.asyncio
async def test_program_filter_can_still_exclude_the_www_twin() -> None:
    client = _client()
    client.bind_scope("https://example.com/")
    client.restrict_scope(lambda host: host == "example.com")
    client.session = _FakeSession({"https://example.com/": (301, "https://www.example.com/")})  # type: ignore[assignment]
    response = await client.get("https://example.com/")
    assert response is not None and response.status == 301
    assert not client.is_in_scope("https://www.example.com/")


def test_twin_detection_both_directions() -> None:
    client = _client()
    client.bind_scope("https://www.example.com/")
    assert client._is_www_twin("example.com")
    assert not client._is_www_twin("api.example.com")
    client.bind_scope("https://example.com/")
    assert client._is_www_twin("www.example.com")
    assert not client._is_www_twin("www.example.com.evil.net")


@pytest.mark.asyncio
async def test_https_to_http_downgrade_drops_credentials_upgrade_keeps_them() -> None:
    client = _client()
    client.bind_scope("https://example.com/")
    client.set_auth_headers({"X-Api-Key": "SECRET"}, {"session": "abc"})
    client.session = _FakeSession(  # type: ignore[assignment]
        {
            "https://example.com/a": (302, "http://example.com/plain"),
            "http://example.com/plain": (200, None),
            "http://example.com/b": (301, "https://example.com/secure"),
            "https://example.com/secure": (200, None),
        }
    )
    await client.get("https://example.com/a")
    downgraded = client.session.sent[1][1]  # type: ignore[attr-defined]
    assert "Cookie" not in downgraded and "X-Api-Key" not in downgraded

    await client.get("http://example.com/b")
    upgraded = client.session.sent[3][1]  # type: ignore[attr-defined]
    assert upgraded.get("Cookie") == "session=abc" and upgraded.get("X-Api-Key") == "SECRET"
