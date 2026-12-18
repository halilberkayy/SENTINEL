"""Bugcrowd Hacker API v1 scope import.

Response shapes follow Bugcrowd's published OpenAPI spec
(docs.bugcrowd.com/hacker-api-specs/hacker-api-1.0.0.yml: Engagement,
EngagementScope, EngagementBrief); no live token was used.
"""

from __future__ import annotations

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from sentinel_dast.core.scope_import import (
    ScopeImportError,
    assets_from_bugcrowd,
    bugcrowd_token_header,
    fetch_bugcrowd_engagement,
    notes_from_bugcrowd,
    program_from_import,
)

ENGAGEMENT_ID = "7c1f3a2e-5b4d-4e6f-8a9b-0c1d2e3f4a5b"
OTHER_ID = "11111111-2222-4333-8444-555555555555"

ENGAGEMENT = {
    "id": ENGAGEMENT_ID,
    "type": "engagement",
    "attributes": {
        "code": "acme-bb",
        "state": "in_progress",
        "name": "Acme Bug Bounty",
        "engagement_type": "Bug Bounty",
        "safe_harbor_status": "full",
    },
}

SCOPE = {
    "engagement_id": ENGAGEMENT_ID,
    "vrt_version": "1.14",
    "in_scope": [
        {"id": "t1", "type": "website", "value": "*.acme.example", "target_group_name": "Core"},
        {
            "id": "t2",
            "type": "api",
            "value": "https://api.acme.example",
            "target_group_description": "Stay under 5 requests per second. Add X-Bugcrowd-Research: acme-bb",
        },
        {"id": "t3", "type": "ip_address", "value": "198.51.100.0/24"},
        {"id": "t4", "type": "android", "value": "com.acme.app"},
        {"id": "t5", "type": "website", "value": None},
    ],
    "out_of_scope": [
        {"type": "website", "value": "status.acme.example", "reason": "Hosted by a vendor"},
    ],
    "vrt_exclusions": [
        {
            "exclusion_type": "out_of_scope",
            "vrt_ids": [{"id": "server_security_misconfiguration.clickjacking", "version": "1.14"}],
            "all_targets": True,
            "notes": "Clickjacking on pages without sensitive actions.",
        }
    ],
}


def test_assets_types_and_exclusions():
    program = program_from_import("acme", "Acme", "bugcrowd", assets_from_bugcrowd(SCOPE))
    assert program.scope.wildcards == ["*.acme.example"]
    assert program.scope.domains == ["api.acme.example"]
    assert program.scope.ips == ["198.51.100.0/24"]
    assert program.exclusions == ["status.acme.example"]
    assert "com.acme.app" in program.notes, "a mobile app is listed, not dropped"
    assert not program.allows("status.acme.example")[0]
    assert program.allows("www.acme.example")[0]


def test_group_rules_become_rate_limit_and_identification_header():
    program = program_from_import("acme", "Acme", "bugcrowd", assets_from_bugcrowd(SCOPE))
    assert program.rate_limit == 5
    assert program.required_headers == {"X-Bugcrowd-Research": "acme-bb"}


def test_paused_engagement_with_redacted_targets_is_refused():
    paused = {**SCOPE, "out_of_scope": [{"type": "website", "value": "REDACTED", "reason": "REDACTED"}]}
    with pytest.raises(ScopeImportError, match="paused"):
        assets_from_bugcrowd(paused)


def test_out_of_scope_without_a_value_fails_closed():
    unnamed = {**SCOPE, "out_of_scope": [{"type": "website", "value": None, "reason": "Legacy"}]}
    with pytest.raises(ScopeImportError, match="widen"):
        program_from_import("acme", "Acme", "bugcrowd", assets_from_bugcrowd(unnamed))


def test_notes_carry_safe_harbor_state_and_vrt_exclusions():
    notes = notes_from_bugcrowd(ENGAGEMENT, SCOPE)
    assert "Safe harbor: full." in notes
    assert any("clickjacking" in n and "all targets" in n for n in notes)
    paused = {**ENGAGEMENT, "attributes": {**ENGAGEMENT["attributes"], "state": "in_progress_paused"}}
    assert "Bugcrowd engagement state: in_progress_paused." in notes_from_bugcrowd(paused, SCOPE)


def test_token_header_keeps_or_adds_the_token_prefix():
    assert bugcrowd_token_header("Token abc:def") == "Token abc:def"
    assert bugcrowd_token_header("abc:def") == "Token abc:def"


@pytest.fixture
async def fake_bugcrowd():
    seen: list[dict] = []

    def record(request: web.Request) -> None:
        seen.append({"path": request.path, "query": dict(request.query), "auth": request.headers.get("Authorization")})

    async def listing(request: web.Request) -> web.Response:
        record(request)
        offset = int(request.query.get("offset", "0"))
        if offset == 0:
            other = {"id": OTHER_ID, "type": "engagement", "attributes": {"code": "other", "name": "Other"}}
            return web.json_response(
                {"data": [other], "pagination": {"offset": 0, "limit": 100, "total_count": 2, "has_more": True}}
            )
        return web.json_response(
            {"data": [ENGAGEMENT], "pagination": {"offset": offset, "limit": 100, "total_count": 2, "has_more": False}}
        )

    async def one(request: web.Request) -> web.Response:
        record(request)
        if request.match_info["eid"] != ENGAGEMENT_ID:
            return web.json_response({"errors": [{"code": "not_found"}]}, status=404)
        return web.json_response({"data": ENGAGEMENT})

    async def scope(request: web.Request) -> web.Response:
        record(request)
        return web.json_response(SCOPE)

    async def brief(request: web.Request) -> web.Response:
        record(request)
        return web.json_response({"errors": [{"code": "brief_not_published"}]}, status=404)

    async def denied(request: web.Request) -> web.Response:
        return web.json_response({"errors": [{"code": "insufficient_scope"}]}, status=403)

    app = web.Application()
    app.router.add_get("/v1/engagements", listing)
    app.router.add_get("/v1/engagements/{eid}", one)
    app.router.add_get("/v1/engagements/{eid}/scope", scope)
    app.router.add_get("/v1/engagements/{eid}/brief", brief)
    app.router.add_get("/denied/v1/engagements/{eid}", denied)
    server = TestServer(app)
    await server.start_server()
    yield f"http://127.0.0.1:{server.port}", seen
    await server.close()


async def test_fetch_by_code_pages_through_the_listing(fake_bugcrowd):
    base, seen = fake_bugcrowd
    engagement, scope, brief = await fetch_bugcrowd_engagement("ACME-BB", "id:secret", api_base=base)
    assert engagement["id"] == ENGAGEMENT_ID and scope["vrt_version"] == "1.14"
    assert brief == {}, "an unpublished brief is optional"
    assert [s["query"].get("offset") for s in seen[:2]] == ["0", "100"]
    assert seen[2]["path"] == f"/v1/engagements/{ENGAGEMENT_ID}/scope"
    assert all(s["auth"] == "Token id:secret" for s in seen)


async def test_fetch_by_id_skips_the_listing(fake_bugcrowd):
    base, seen = fake_bugcrowd
    await fetch_bugcrowd_engagement(ENGAGEMENT_ID, "Token id:secret", api_base=base)
    assert seen[0]["path"] == f"/v1/engagements/{ENGAGEMENT_ID}"
    assert not any(s["path"] == "/v1/engagements" for s in seen)


async def test_unknown_code_and_missing_scope_scope_are_reported(fake_bugcrowd):
    base, _ = fake_bugcrowd
    with pytest.raises(LookupError):
        await fetch_bugcrowd_engagement("nope", "id:secret", api_base=base)
    with pytest.raises(LookupError):
        await fetch_bugcrowd_engagement(OTHER_ID, "id:secret", api_base=base)
    with pytest.raises(PermissionError, match="read:engagement_list"):
        await fetch_bugcrowd_engagement(ENGAGEMENT_ID, "id:secret", api_base=f"{base}/denied")


def test_cli_imports_from_bugcrowd(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli
    from sentinel_dast.core import scope_import

    async def fake_fetch(engagement, token, **kwargs):
        assert (engagement, token, kwargs) == ("acme-bb", "Token id:secret", {"region": "eu"})
        return ENGAGEMENT, SCOPE, {"additional_information": "Max 2 requests per second."}

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(scope_import, "fetch_bugcrowd_engagement", fake_fetch)
    monkeypatch.setenv("BUGCROWD_API_TOKEN", "Token id:secret")
    outcome = CliRunner().invoke(
        program_cli, ["import-scope", "--id", "acme", "--bugcrowd", "acme-bb", "--bugcrowd-region", "eu"]
    )
    assert outcome.exit_code == 0, outcome.output
    saved = (tmp_path / "config" / "programs" / "acme.yml").read_text()
    assert "platform: bugcrowd" in saved and "*.acme.example" in saved and "Acme Bug Bounty" in saved
    assert "rate_limit: 2" in saved, "the strictest rate in brief and scope wins"
    assert "secret" not in saved, "the token is never written to the program file"


def test_cli_bugcrowd_needs_a_token(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUGCROWD_API_TOKEN", raising=False)
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "acme", "--bugcrowd", "acme-bb"])
    assert outcome.exit_code == 2 and "BUGCROWD_API_TOKEN" in outcome.output
