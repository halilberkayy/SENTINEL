"""Intigriti Researcher API scope import.

The response shapes follow Intigriti's own scope importer (github.com/intigriti/iqs,
models Program, ProgramDetails, Domain); no live token was used.
"""

from __future__ import annotations

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from sentinel_dast.core.scope_import import (
    assets_from_intigriti,
    fetch_intigriti_program,
    program_from_import,
    rules_from_intigriti,
)

PROGRAM_ID = "0b3b1f5e-6d3a-4c1e-9a4e-2f1d7c9b8a10"


def _enum(value: str, ident: int = 1) -> dict:
    return {"id": ident, "value": value}


DETAILS = {
    "id": PROGRAM_ID,
    "handle": "acme",
    "name": "Acme Corp",
    "following": True,
    "domains": {
        "id": "v1",
        "createdAt": 1765000000,
        "content": [
            {"id": "d1", "type": _enum("Wildcard"), "endpoint": "*.acme.example", "tier": _enum("Tier 1")},
            {"id": "d2", "type": _enum("Url"), "endpoint": "https://shop.acme.example", "tier": _enum("Tier 2")},
            {"id": "d3", "type": _enum("IpRange"), "endpoint": "198.51.100.0/24", "tier": _enum("Tier 3")},
            {"id": "d4", "type": _enum("Url"), "endpoint": "status.acme.example", "tier": _enum("Out Of Scope")},
            {"id": "d5", "type": _enum("Android"), "endpoint": "com.acme.app", "tier": _enum("Tier 2")},
        ],
    },
    "rulesOfEngagement": {
        "id": "r1",
        "createdAt": 1765000000,
        "content": {
            "description": "Be nice.",
            "testingRequirements": {
                "intigritiMe": False,
                "automatedTooling": 2,
                "userAgent": "Intigriti-<username>",
                "requestHeader": "X-Bug-Bounty: intigriti",
            },
            "safeHarbour": True,
        },
        "attachments": [],
    },
    "webLinks": {"detail": "https://app.intigriti.com/programs/acme/acme/detail"},
}


def test_assets_types_tiers_and_exclusions():
    program = program_from_import("acme", "Acme", "intigriti", assets_from_intigriti(DETAILS))
    assert program.scope.wildcards == ["*.acme.example"]
    assert program.scope.domains == ["shop.acme.example"], "an origin-only URL is its host, as for HackerOne"
    assert program.scope.ips == ["198.51.100.0/24"]
    assert program.exclusions == ["status.acme.example"], "an Out Of Scope tier is an exclusion"
    assert "com.acme.app" in program.notes, "a mobile app is listed, not dropped"
    assert not program.allows("status.acme.example")[0]


def test_testing_requirements_become_headers_or_templates():
    rules, notes = rules_from_intigriti(DETAILS)
    assert rules.headers == {"X-Bug-Bounty": "intigriti"}
    assert rules.header_templates == {"User-Agent": "Intigriti-<username>"}, "a placeholder needs your handle"
    assert any("automatedTooling setting: 2" in n for n in notes)

    program = program_from_import(
        "acme", "Acme", "intigriti", assets_from_intigriti(DETAILS), platform_rules=rules, extra_notes=notes
    )
    assert program.required_headers == {"X-Bug-Bounty": "intigriti"}
    assert "User-Agent: Intigriti-<username>" in program.notes


@pytest.fixture
async def fake_intigriti():
    seen: list[dict] = []

    async def listing(request: web.Request) -> web.Response:
        seen.append({"path": request.path, "query": dict(request.query), "auth": request.headers.get("Authorization")})
        return web.json_response(
            {"maxCount": 2, "records": [{"id": "other", "handle": "other"}, {"id": PROGRAM_ID, "handle": "acme"}]}
        )

    async def details(request: web.Request) -> web.Response:
        seen.append({"path": request.path, "auth": request.headers.get("Authorization")})
        if request.match_info["program_id"] != PROGRAM_ID:
            return web.json_response({}, status=404)
        return web.json_response(DETAILS)

    async def denied(request: web.Request) -> web.Response:
        return web.json_response({}, status=401)

    app = web.Application()
    app.router.add_get("/v1/programs", listing)
    app.router.add_get("/v1/programs/{program_id}", details)
    app.router.add_get("/denied/v1/programs/{program_id}", denied)
    server = TestServer(app)
    await server.start_server()
    yield f"http://127.0.0.1:{server.port}", seen
    await server.close()


async def test_fetch_by_handle_looks_up_the_id(fake_intigriti):
    base, seen = fake_intigriti
    details = await fetch_intigriti_program("acme", "pat-value", api_base=f"{base}/v1")
    assert details["name"] == "Acme Corp"
    assert seen[0]["query"] == {"limit": "500", "offset": "0"}
    assert seen[1]["path"] == f"/v1/programs/{PROGRAM_ID}"
    assert all(s["auth"] == "Bearer pat-value" for s in seen)


async def test_fetch_by_id_skips_the_listing(fake_intigriti):
    base, seen = fake_intigriti
    await fetch_intigriti_program(PROGRAM_ID, "pat-value", api_base=f"{base}/v1")
    assert [s["path"] for s in seen] == [f"/v1/programs/{PROGRAM_ID}"]


async def test_unknown_handle_and_bad_token_are_reported(fake_intigriti):
    base, _ = fake_intigriti
    with pytest.raises(LookupError):
        await fetch_intigriti_program("nope", "pat-value", api_base=f"{base}/v1")
    with pytest.raises(PermissionError):
        await fetch_intigriti_program(PROGRAM_ID, "expired", api_base=f"{base}/denied/v1")


def test_cli_imports_from_intigriti(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli
    from sentinel_dast.core import scope_import

    async def fake_fetch(program, token, **kwargs):
        assert (program, token) == ("acme", "pat-value")
        return DETAILS

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(scope_import, "fetch_intigriti_program", fake_fetch)
    monkeypatch.setenv("INTIGRITI_API_TOKEN", "pat-value")
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "acme", "--intigriti", "acme"])
    assert outcome.exit_code == 0, outcome.output
    saved = (tmp_path / "config" / "programs" / "acme.yml").read_text()
    assert "platform: intigriti" in saved and "*.acme.example" in saved and "X-Bug-Bounty" in saved
    assert "pat-value" not in saved, "the token is never written to the program file"


def test_cli_intigriti_needs_a_token(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("INTIGRITI_API_TOKEN", raising=False)
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "acme", "--intigriti", "acme"])
    assert outcome.exit_code == 2 and "INTIGRITI_API_TOKEN" in outcome.output


def _with(domains=None, requirements=None) -> dict:
    details = {**DETAILS, "domains": {"content": domains if domains is not None else DETAILS["domains"]["content"]}}
    if requirements is not None:
        details["rulesOfEngagement"] = {"content": {"testingRequirements": requirements}}
    return details


@pytest.mark.parametrize("tier", ["Out of scope", "OUT_OF_SCOPE", "out-of-scope", "Pending", "", None])
def test_only_known_in_scope_tiers_count(tier):
    domain = {
        "type": _enum("Wildcard"),
        "endpoint": "*.acme.example",
        "tier": _enum(tier) if tier is not None else None,
    }
    assert assets_from_intigriti(_with([domain]))[0].in_scope is False


@pytest.mark.parametrize("tier", ["Tier 1", "tier_3", "No Bounty"])
def test_known_tiers_are_in_scope(tier):
    domain = {"type": _enum("Url"), "endpoint": "shop.acme.example", "tier": _enum(tier)}
    assert assets_from_intigriti(_with([domain]))[0].in_scope is True


def test_an_unknown_tier_is_named_in_the_notes():
    domain = {"type": _enum("Url"), "endpoint": "beta.acme.example", "tier": _enum("Pending")}
    _, notes = rules_from_intigriti(_with([domain]))
    assert any("beta.acme.example (tier Pending)" in n for n in notes)


@pytest.mark.parametrize(
    "header",
    ["Host: internal.acme.example", "X-Forwarded-For: 127.0.0.1", "Cookie: session=1", "Bad Name: x", "X-Ok: a\rb"],
)
def test_dangerous_requested_headers_are_not_applied(header):
    rules, notes = rules_from_intigriti(_with(requirements={"requestHeader": header}))
    assert rules.headers == {} and rules.header_templates == {}
    assert any("not applied" in n for n in notes)


def test_program_files_refuse_routing_headers_too():
    from sentinel_dast.core.programs import ProgramError, program_from_dict

    raw = {"id": "acme", "name": "Acme", "scope": {"domains": ["acme.example"]}}
    assert program_from_dict({**raw, "required_headers": {"X-Bug-Bounty": "me"}}).required_headers
    for bad in ({"Host": "evil.example"}, {"Transfer-Encoding": "chunked"}, {"X-Ok": "a\nb"}):
        with pytest.raises(ProgramError):
            program_from_dict({**raw, "required_headers": bad})


@pytest.mark.parametrize("name", ["X-Real-IP", "X-Original-Host", "X-HTTP-Method", "X-Custom-Thing", "True-Client-IP"])
def test_imports_apply_identification_headers_only(name):
    from sentinel_dast.core.scope_import import rules_from_text

    rules, notes = rules_from_intigriti(_with(requirements={"requestHeader": f"{name}: 1"}))
    assert rules.headers == {} and any(name in n for n in notes)
    assert rules_from_text(f"Send {name}: 1 on every request").headers == {}


@pytest.mark.parametrize("name", ["X-Bug-Bounty", "X-HackerOne-Research", "X-Intigriti-Username", "X-Bugcrowd-Ninja"])
def test_identification_headers_are_applied(name):
    rules, _ = rules_from_intigriti(_with(requirements={"requestHeader": f"{name}: halil"}))
    assert rules.headers == {name: "halil"}


def test_program_files_refuse_ip_spoofing_headers():
    from sentinel_dast.core.programs import ProgramError, program_from_dict

    raw = {"id": "acme", "name": "Acme", "scope": {"domains": ["acme.example"]}}
    for bad in ("X-Real-IP", "True-Client-IP", "X-Original-Host", "X-Method-Override"):
        with pytest.raises(ProgramError):
            program_from_dict({**raw, "required_headers": {bad: "1"}})
