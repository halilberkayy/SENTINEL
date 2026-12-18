"""Program scope import: HackerOne API and CSV, plain text lists."""

from __future__ import annotations

import base64

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from sentinel_dast.core.scope_import import (
    ScopeAsset,
    assets_from_hackerone_csv,
    assets_from_hackerone_json,
    assets_from_text,
    classify,
    fetch_hackerone_scope,
    program_from_import,
)


def _scope(identifier, asset_type="URL", eligible=True):
    return {
        "id": identifier,
        "type": "structured-scope",
        "attributes": {
            "asset_identifier": identifier,
            "asset_type": asset_type,
            "eligible_for_submission": eligible,
            "eligible_for_bounty": eligible,
            "instruction": "",
            "max_severity": "critical",
        },
    }


@pytest.fixture
async def fake_h1():
    seen = []

    async def scopes(request: web.Request) -> web.Response:
        seen.append({"auth": request.headers.get("Authorization"), "query": dict(request.query)})
        base = f"http://{request.headers['Host']}/v1"
        if request.query.get("page[number]") == "2":
            return web.json_response(
                {"data": [_scope("status.example.com", "URL", False)], "links": {"next": "https://evil.example/steal"}}
            )
        return web.json_response(
            {
                "data": [
                    _scope("api.example.com"),
                    _scope("*.example.com", "WILDCARD"),
                    _scope("com.example.app", "GOOGLE_PLAY_APP_ID"),
                ],
                "links": {
                    "next": f"{base}/hackers/programs/acme/structured_scopes?page%5Bnumber%5D=2&page%5Bsize%5D=100"
                },
            }
        )

    async def missing(request: web.Request) -> web.Response:
        return web.json_response({"errors": []}, status=404)

    app = web.Application()
    app.router.add_get("/v1/hackers/programs/acme/structured_scopes", scopes)
    app.router.add_get("/v1/hackers/programs/nope/structured_scopes", missing)
    server = TestServer(app)
    await server.start_server()
    yield f"http://127.0.0.1:{server.port}/v1", seen
    await server.close()


async def test_hackerone_api_pages_and_auth(fake_h1):
    api, seen = fake_h1
    pages = await fetch_hackerone_scope("acme", "hunter", "secret-token", api_base=api)
    assert len(pages) == 2, "pagination must stop at a next link that leaves the API host"
    assert seen[0]["auth"] == "Basic " + base64.b64encode(b"hunter:secret-token").decode()
    assert seen[0]["query"]["page[size]"] == "100"

    program = program_from_import("acme", "Acme", "hackerone", assets_from_hackerone_json(pages))
    assert program.scope.domains == ["api.example.com"]
    assert program.scope.wildcards == ["*.example.com"]
    assert program.exclusions == ["status.example.com"]
    assert "com.example.app (GOOGLE_PLAY_APP_ID)" in program.notes
    assert program.allows("https://shop.example.com")[0] and not program.allows("https://status.example.com")[0]


async def test_unknown_program_is_reported(fake_h1):
    api, _ = fake_h1
    with pytest.raises(LookupError):
        await fetch_hackerone_scope("nope", "u", "t", api_base=api)


def test_hackerone_csv():
    text = (
        "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n"
        "https://app.example.com/api/v2,URL,,true,true,critical\n"
        '"a.example.com, b.example.com",URL,,true,true,high\n'
        "legacy.example.com,URL,,false,false,none\n"
        "10.0.0.0/8,CIDR,,true,true,high\n"
    )
    scope = classify(assets_from_hackerone_csv(text))
    assert scope.urls == ["https://app.example.com/api/v2"]
    assert scope.domains == ["a.example.com", "b.example.com"]
    assert scope.exclusions == ["legacy.example.com"]
    assert scope.ips == ["10.0.0.0/8"] and scope.untestable == []


def test_text_list_for_platforms_without_an_api():
    text = "# Bugcrowd targets\n*.example.org\nwww.example.org\n- admin.example.org  # out of scope\n192.0.2.10\n10.1.0.0/16\n"
    scope = classify(assets_from_text(text))
    assert scope.wildcards == ["*.example.org"] and scope.domains == ["www.example.org"]
    assert scope.exclusions == ["admin.example.org"]
    assert scope.ips == ["192.0.2.10/32", "10.1.0.0/16"], "a CIDR must not shrink to one address"


def test_nothing_testable_is_refused():
    from sentinel_dast.core.programs import ProgramError

    with pytest.raises(ProgramError):
        program_from_import("apps", "Apps", "hackerone", [ScopeAsset("com.example.app", "GOOGLE_PLAY_APP_ID")])


def test_cli_import_from_text_file(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli

    monkeypatch.chdir(tmp_path)
    (tmp_path / "targets.txt").write_text("*.example.org\n- admin.example.org\n")
    runner = CliRunner()
    first = runner.invoke(
        program_cli, ["import-scope", "--id", "exorg", "--platform", "bugcrowd", "--file", "targets.txt"]
    )
    assert first.exit_code == 0, first.output
    saved = (tmp_path / "config" / "programs" / "exorg.yml").read_text()
    assert "*.example.org" in saved and "admin.example.org" in saved

    again = runner.invoke(program_cli, ["import-scope", "--id", "exorg", "--file", "targets.txt"])
    assert again.exit_code == 2 and "--force" in again.output


def test_cli_handle_needs_credentials(monkeypatch, tmp_path):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "acme", "--handle", "acme"])
    assert outcome.exit_code == 2 and "HACKERONE_API_TOKEN" in outcome.output


def test_out_of_scope_assets_of_any_type_become_exclusions():
    scope = classify(
        [
            ScopeAsset("*.example.com", "WILDCARD"),
            ScopeAsset("*.internal.example.com", "OTHER", in_scope=False),
            ScopeAsset("https://legacy.example.com/admin", "SOURCE_CODE", in_scope=False),
        ]
    )
    assert scope.exclusions == ["*.internal.example.com", "legacy.example.com"]
    assert scope.unrepresented_exclusions == []


def test_unrepresentable_exclusion_refuses_the_import():
    from sentinel_dast.core.scope_import import ScopeImportError

    assets = [ScopeAsset("*.example.com", "WILDCARD"), ScopeAsset("Acme corporate VPN", "OTHER", in_scope=False)]
    with pytest.raises(ScopeImportError, match="Acme corporate VPN"):
        program_from_import("acme", "Acme", "hackerone", assets)
    program = program_from_import("acme", "Acme", "hackerone", assets, allow_unrepresented_exclusions=True)
    assert "OUT OF SCOPE but not enforced" in program.notes and "Acme corporate VPN" in program.notes


def test_cidr_exclusion_is_now_enforced():
    assets = [ScopeAsset("*.example.com", "WILDCARD"), ScopeAsset("10.0.0.0/8", "CIDR", in_scope=False)]
    program = program_from_import("acme", "Acme", "hackerone", assets)
    assert program.exclusions == ["10.0.0.0/8"]
    assert not program.allows("http://10.2.3.4/")[0]


def test_cli_refuses_lossy_import(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli

    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.txt").write_text("*.example.org\n- Acme corporate VPN\n")
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "x1", "--file", "t.txt"])
    assert outcome.exit_code == 1 and "widen" in outcome.output
    assert not (tmp_path / "config" / "programs" / "x1.yml").exists()


def test_rules_are_read_from_a_brief():
    from sentinel_dast.core.scope_import import rules_from_text

    brief = (
        "Please keep automated testing under 5 requests per second.\n"
        "Never exceed 120 requests/minute on the login endpoint.\n"
        "Add the header X-Bug-Bounty: <your hackerone username> to every request.\n"
        "Also send X-Program-Id: acme-2026.\n"
    )
    rules = rules_from_text(brief)
    assert rules.rate_limit == 2.0  # 120/min is the stricter figure
    assert rules.headers == {"X-Program-Id": "acme-2026"}
    assert rules.header_templates == {"X-Bug-Bounty": "<your hackerone username>"}


def test_import_applies_rules_and_scan_caps_the_rate(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli
    from sentinel_dast.core.programs import ProgramStore

    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.txt").write_text("*.example.org\n# max 3 req/s, send X-Test-Run: sentinel\n")
    outcome = CliRunner().invoke(program_cli, ["import-scope", "--id", "r1", "--file", "t.txt"])
    assert outcome.exit_code == 0, outcome.output
    program = ProgramStore().load("r1")
    assert program.rate_limit == 3.0 and program.required_headers == {"X-Test-Run": "sentinel"}
