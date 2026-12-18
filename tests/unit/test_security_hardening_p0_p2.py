"""
Regression tests for P0 (dashboard bind & fail-closed auth), P1 (AI opt-in &
allowlist redaction, deployment/OCI metadata), and P2 (reproducible lock drift).
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import web_app
from sentinel_dast._version import __version__
from sentinel_dast.core.security.auth import AuthenticationManager, Role, User
from sentinel_dast.reporting.ai_narrator import (
    AINarrator,
    AIProvider,
    NarratorConfig,
    sanitize_scan_data_for_ai,
    strip_url_sensitive_parts,
)
from sentinel_dast.web.app import app as dashboard_app
from sentinel_dast.web.app import scan_manager

REPO_ROOT = Path(__file__).resolve().parents[2]

SYNTHETIC_SENSITIVE_MARKERS = [
    "S3cr3tPass",
    "SYNTH_QUERY_TOKEN_999",
    "SYNTH_SESS_777",
    "frag_secret",
    "SYNTH_BEARER_HEADER_111",
    "SYNTH_COOKIE_VAL_222",
    "SYNTH_SETCOOKIE_333",
    "AKIAIOSFODNN7EXAMPLE",
    "SYNTH_JWT_SIG_444444",
    "SYNTH_EVIDENCE_555",
    "SYNTH_RAW_BODY_666",
]


def _synthetic_sensitive_scan() -> dict:
    return {
        "scan_id": "scan-synth-001",
        "url": "https://svcuser:S3cr3tPass@app.example.test/api/v1/orders?api_key=SYNTH_QUERY_TOKEN_999&session=SYNTH_SESS_777#frag_secret",
        "timestamp": "2026-12-09T10:00:00Z",
        "results": [
            {
                "module": "headers_scanner",
                "status": "completed",
                "vulnerabilities": [
                    {
                        "title": "Missing CSP on https://app.example.test/api/v1/orders?api_key=SYNTH_QUERY_TOKEN_999",
                        "severity": "high",
                        "type": "missing_csp",
                        "cwe_id": "CWE-693",
                        "cvss_score": 6.5,
                        "description": (
                            "Observed Authorization: Bearer SYNTH_BEARER_HEADER_111 and "
                            "Cookie: sessionid=SYNTH_COOKIE_VAL_222 with AWS AKIAIOSFODNN7EXAMPLE "
                            "and JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aF91c2VyIn0.SYNTH_JWT_SIG_444444"
                        ),
                        "remediation": "Set a strict Content-Security-Policy header.",
                        "headers": {"Authorization": "Bearer SYNTH_BEARER_HEADER_111"},
                        "cookies": {"sessionid": "SYNTH_COOKIE_VAL_222"},
                        "set_cookie": "sid=SYNTH_SETCOOKIE_333; HttpOnly",
                        "evidence": {
                            "url": "https://app.example.test/api/v1/orders?token=SYNTH_EVIDENCE_555",
                            "request": "GET /api/v1/orders?token=SYNTH_EVIDENCE_555 HTTP/1.1",
                            "response": "SYNTH_RAW_BODY_666",
                        },
                    }
                ],
            }
        ],
    }


def _clear_dashboard_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SENTINEL_WEB_HOST",
        "SENTINEL_WEB_PORT",
        "SENTINEL_WEB_ALLOW_REMOTE",
        "SENTINEL_WEB_REQUIRE_AUTH",
        "SENTINEL_WEB_AUTH_TOKEN",
        "SENTINEL_JWT_SECRET",
        "JWT_SECRET_KEY",
    ):
        monkeypatch.delenv(var, raising=False)


# ── P0: Local dashboard bind and fail-closed remote access control ────────────


def test_dashboard_defaults_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    host, port = web_app.resolve_dashboard_bind()
    assert host == "127.0.0.1"
    assert port == 8000


def test_dashboard_rejects_remote_bind_without_explicit_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    with pytest.raises(RuntimeError, match="allow-remote"):
        web_app.resolve_dashboard_bind(host="0.0.0.0")


def test_dashboard_remote_bind_fails_closed_without_auth_config(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    with pytest.raises(RuntimeError, match="SENTINEL_WEB_AUTH_TOKEN"):
        web_app.resolve_dashboard_bind(host="0.0.0.0", allow_remote=True)

    # Weak token (<24 chars) must also fail closed
    monkeypatch.setenv("SENTINEL_WEB_AUTH_TOKEN", "too-short-token")
    with pytest.raises(RuntimeError, match="SENTINEL_WEB_AUTH_TOKEN"):
        web_app.resolve_dashboard_bind(host="0.0.0.0", allow_remote=True)


def test_dashboard_remote_bind_succeeds_with_strong_token_or_jwt(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    monkeypatch.setenv("SENTINEL_WEB_AUTH_TOKEN", "synthetic-strong-dashboard-token-0123456789")
    assert web_app.resolve_dashboard_bind(host="0.0.0.0", allow_remote=True) == ("0.0.0.0", 8000)

    _clear_dashboard_env(monkeypatch)
    monkeypatch.setenv("SENTINEL_JWT_SECRET", "synthetic-jwt-secret-key-for-tests")
    assert web_app.resolve_dashboard_bind(host="0.0.0.0", allow_remote=True) == ("0.0.0.0", 8000)


def test_dashboard_http_and_ws_fail_closed_when_remote_misconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    monkeypatch.setenv("SENTINEL_WEB_ALLOW_REMOTE", "true")

    client = TestClient(dashboard_app, base_url="http://127.0.0.1")
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["auth_required"] is True

    resp = client.get("/api/scans/history")
    assert resp.status_code == 503

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws"):
            pass
    assert exc_info.value.code == 1011


def test_dashboard_http_and_ws_enforce_bearer_token(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    token = "synthetic-dashboard-bearer-token-9876543210"
    monkeypatch.setenv("SENTINEL_WEB_ALLOW_REMOTE", "true")
    monkeypatch.setenv("SENTINEL_WEB_AUTH_TOKEN", token)

    client = TestClient(dashboard_app, base_url="http://127.0.0.1")

    # Missing or invalid credentials -> 401
    assert client.get("/api/scans/history").status_code == 401
    assert client.get("/api/scans/history", headers={"Authorization": "Bearer wrong-token"}).status_code == 401

    # Valid Bearer token -> 200
    ok_resp = client.get("/api/scans/history", headers={"Authorization": f"Bearer {token}"})
    assert ok_resp.status_code == 200

    # WebSocket without token -> 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws"):
            pass
    assert exc_info.value.code == 1008

    # WebSocket with valid Bearer header -> accepted
    with client.websocket_connect("/ws", headers={"Authorization": f"Bearer {token}"}):
        pass

    # WebSocket with valid query token -> accepted
    with client.websocket_connect(f"/ws?token={token}"):
        pass


def test_dashboard_reuses_authentication_manager_jwt(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    jwt_secret = "synthetic-shared-jwt-secret-for-dashboard-test"
    monkeypatch.setenv("SENTINEL_WEB_ALLOW_REMOTE", "true")
    monkeypatch.setenv("SENTINEL_JWT_SECRET", jwt_secret)

    auth_mgr = AuthenticationManager(secret_key=jwt_secret)
    user = User(
        id="u-synth-1",
        username="analyst",
        email="analyst@example.com",
        role=Role.ANALYST,
        created_at=datetime.now(UTC),
    )
    jwt_token = auth_mgr.create_access_token(user).access_token

    client = TestClient(dashboard_app, base_url="http://127.0.0.1")
    assert client.get("/api/scans/history").status_code == 401
    assert client.get("/api/scans/history", headers={"Authorization": "Bearer not-a-valid-jwt"}).status_code == 401
    ok_resp = client.get("/api/scans/history", headers={"Authorization": f"Bearer {jwt_token}"})
    assert ok_resp.status_code == 200

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws", headers={"Authorization": "Bearer not-a-valid-jwt"}):
            pass
    assert exc_info.value.code == 1008

    with client.websocket_connect("/ws", headers={"Authorization": f"Bearer {jwt_token}"}):
        pass


# ── P1: Customer data protection in outbound AI reports ───────────────────────


@pytest.mark.asyncio
async def test_ai_narrator_blocks_outbound_call_without_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINEL_AI_OPT_IN", raising=False)
    config = NarratorConfig(provider=AIProvider.OPENAI, api_key="sk-synthetic-test-key-123456")
    narrator = AINarrator(config)
    mock_client = MagicMock()
    mock_client.chat.completions.create = AsyncMock()
    narrator._client = mock_client

    assert narrator.is_configured is False
    with pytest.raises(PermissionError, match="SENTINEL_AI_OPT_IN"):
        await narrator.generate_executive_summary(_synthetic_sensitive_scan())

    mock_client.chat.completions.create.assert_not_awaited()


@pytest.mark.asyncio
async def test_ai_narrator_strips_sensitive_values_from_provider_and_logs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("SENTINEL_AI_OPT_IN", "true")
    scan = _synthetic_sensitive_scan()

    # Direct allowlist check
    sanitized = sanitize_scan_data_for_ai(scan, detailed=True)
    assert sanitized["target"] == "https://app.example.test/api/v1/orders"
    assert strip_url_sensitive_parts(scan["url"]) == "https://app.example.test/api/v1/orders"
    assert "evidence" not in sanitized["vulnerabilities"][0]
    assert "headers" not in sanitized["vulnerabilities"][0]
    assert "cookies" not in sanitized["vulnerabilities"][0]

    captured_prompts: list[str] = []

    async def fake_create(**kwargs):
        for msg in kwargs.get("messages", []):
            captured_prompts.append(str(msg.get("content", "")))
        choice = MagicMock()
        choice.message.content = "Synthetic narrative OK"
        resp = MagicMock()
        resp.choices = [choice]
        return resp

    config = NarratorConfig(
        provider=AIProvider.OPENAI,
        api_key="sk-synthetic-test-key-123456",
        allow_external_ai=True,
    )
    narrator = AINarrator(config)
    narrator._client = MagicMock()
    narrator._client.chat.completions.create = AsyncMock(side_effect=fake_create)

    with caplog.at_level(logging.DEBUG):
        await narrator.generate_executive_summary(scan)
        await narrator.generate_technical_report(scan)
        await narrator.generate_risk_narrative(scan)
        await narrator.generate_remediation_plan(scan["results"][0]["vulnerabilities"])
        await narrator.generate_attack_scenario(scan["results"][0]["vulnerabilities"][0])

    assert len(captured_prompts) >= 5
    combined_prompts = "\n".join(captured_prompts)
    combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)

    assert "https://app.example.test/api/v1/orders" in combined_prompts
    assert "CWE-693" in combined_prompts

    for marker in SYNTHETIC_SENSITIVE_MARKERS:
        assert marker not in combined_prompts, f"Sensitive marker leaked into AI prompt: {marker}"
        assert marker not in combined_logs, f"Sensitive marker leaked into logs: {marker}"


def test_ai_api_requires_opt_in_while_local_export_remains_available(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_dashboard_env(monkeypatch)
    monkeypatch.delenv("SENTINEL_AI_OPT_IN", raising=False)
    monkeypatch.setenv("GOOGLE_AI_API_KEY", "synthetic-google-ai-key-for-test")

    scan = _synthetic_sensitive_scan()
    scan_manager.last_scan_results[scan["scan_id"]] = scan
    try:
        client = TestClient(dashboard_app, base_url="http://127.0.0.1")

        # AI status reports opt-in disabled
        status_resp = client.get("/api/ai/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["opt_in_enabled"] is False
        assert status_resp.json()["enabled"] is False

        # Outbound AI blocked with 403 without opt-in
        gen_resp = client.post("/api/ai/generate", json={"scan_id": scan["scan_id"]})
        assert gen_resp.status_code == 403

        # Even if server env opt-in is enabled, request must explicitly pass opt_in_external_ai=True
        monkeypatch.setenv("SENTINEL_AI_OPT_IN", "true")
        gen_resp_no_flag = client.post("/api/ai/generate", json={"scan_id": scan["scan_id"]})
        assert gen_resp_no_flag.status_code == 403

        # Local offline report export still works without AI opt-in
        monkeypatch.delenv("SENTINEL_AI_OPT_IN", raising=False)
        export_resp = client.get(f"/api/scans/{scan['scan_id']}/export?format=json")
        assert export_resp.status_code == 200
        assert scan["scan_id"] in export_resp.text
    finally:
        scan_manager.last_scan_results.pop(scan["scan_id"], None)


# ── P1 & P2: Version/OCI metadata alignment and dependency lock drift ─────────


def test_release_version_and_docker_oci_metadata_aligned() -> None:
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_text)
    assert m_ver is not None
    pyproject_version = m_ver.group(1)
    assert pyproject_version == __version__

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    m_arg = re.search(r"(?m)^ARG\s+SENTINEL_VERSION=([^\s]+)", dockerfile_text)
    assert m_arg is not None
    assert m_arg.group(1) == pyproject_version
    assert 'org.opencontainers.image.version="${SENTINEL_VERSION}"' in dockerfile_text
    assert 'org.opencontainers.image.licenses="MIT"' not in dockerfile_text
    assert 'org.opencontainers.image.licenses="Apache-2.0"' in dockerfile_text


def test_requirements_txt_matches_poetry_lock() -> None:
    import importlib.util

    script_path = REPO_ROOT / "scripts" / "sync_requirements.py"
    spec = importlib.util.spec_from_file_location("sync_requirements", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    expected = mod.render_requirements(REPO_ROOT / "poetry.lock")
    actual = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert actual == expected, "requirements.txt drifted from poetry.lock; run python3 scripts/sync_requirements.py"
