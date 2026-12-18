"""Upstream proxy support (Burp Suite / Caido style)."""

from __future__ import annotations

import asyncio

from sentinel_dast.core.config import Config
from sentinel_dast.core.http_client import HTTPClient


async def _recording_proxy() -> tuple[asyncio.AbstractServer, int, list[str]]:
    seen: list[str] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request_line = (await reader.readline()).decode("latin-1").strip()
        while (await reader.readline()) not in (b"\r\n", b""):
            pass
        seen.append(request_line)
        body = b"via-proxy"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], seen


async def test_requests_go_through_the_proxy_and_scope_still_applies():
    server, port, seen = await _recording_proxy()
    config = Config().network
    config.proxy = f"http://127.0.0.1:{port}"
    config.max_retries = 0
    client = HTTPClient(config)
    client.bind_scope("http://target.example", [])
    try:
        response = await client.get("http://target.example/page?q=1")
        assert response is not None and await response.text() == "via-proxy"
        assert seen == ["GET http://target.example/page?q=1 HTTP/1.1"]

        assert await client.get("http://other.example/") is None
        assert len(seen) == 1, "an off-scope request reached the proxy"
    finally:
        await client.close()
        server.close()
        await server.wait_closed()


def test_cli_rejects_a_non_http_proxy():
    from click.testing import CliRunner

    from sentinel_dast.cli.commands import main

    outcome = CliRunner().invoke(main, ["--url", "https://example.com", "--no-interactive", "--proxy", "socks5://x:1"])
    assert outcome.exit_code == 1
    assert "--proxy must be an http" in outcome.output


# ── Surface import: OpenAPI, HAR, Burp XML ───────────────────────────

import base64  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from sentinel_dast.core.imports import ImportFormatError, load_seed_file  # noqa: E402

OPENAPI = {
    "openapi": "3.0.0",
    "paths": {
        "/api/users": {
            "get": {"parameters": [{"name": "search", "in": "query", "schema": {"type": "string"}}]},
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"type": "object", "properties": {"email": {"type": "string"}}}}
                    }
                }
            },
        }
    },
}


def _har(*requests):
    return {"log": {"entries": [{"request": r} for r in requests]}}


def test_openapi_yaml_gives_query_and_json_points(tmp_path):
    import yaml

    path = tmp_path / "api.yaml"
    path.write_text(yaml.safe_dump(OPENAPI))
    points, routes = load_seed_file(path, "https://api.example.com")
    kinds = {(p.location, p.name, p.method) for p in points}
    assert ("query", "search", "GET") in kinds and ("json", "email", "POST") in kinds
    assert "https://api.example.com/api/users" in routes


def test_har_gives_query_form_and_json_points(tmp_path):
    path = tmp_path / "session.har"
    path.write_text(
        json.dumps(
            _har(
                {"method": "GET", "url": "https://app.example.com/search?q=shoes"},
                {
                    "method": "POST",
                    "url": "https://app.example.com/login",
                    "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "user=a&pass=b"},
                },
                {
                    "method": "PUT",
                    "url": "https://app.example.com/api/profile",
                    "postData": {"mimeType": "application/json; charset=utf-8", "text": '{"bio": "hi"}'},
                },
            )
        )
    )
    points, _ = load_seed_file(path, "https://app.example.com")
    kinds = {(p.location, p.name, p.method) for p in points}
    assert {("query", "q", "GET"), ("form", "user", "POST"), ("json", "bio", "PUT")} <= kinds


def test_burp_xml_with_base64_request(tmp_path):
    raw = "POST /comment HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ntext=hi"
    xml = (
        '<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items><item>'
        "<url>https://app.example.com/comment</url><method>POST</method>"
        f'<request base64="true">{base64.b64encode(raw.encode()).decode()}</request></item></items>'
    )
    path = tmp_path / "burp.xml"
    path.write_text(xml)
    points, _ = load_seed_file(path, "https://app.example.com")
    assert [(p.location, p.name, p.method, p.original_value) for p in points] == [("form", "text", "POST", "hi")]


@pytest.mark.parametrize(
    "xml",
    [
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x"><!ENTITY b "&a;&a;">]><items>&b;</items>',
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><items>&x;</items>',
    ],
)
def test_burp_xml_entities_are_refused(tmp_path, xml):
    path = tmp_path / "evil.xml"
    path.write_text(xml)
    with pytest.raises(ImportFormatError):
        load_seed_file(path, "https://app.example.com")


def test_unknown_format_is_refused(tmp_path):
    path = tmp_path / "x.json"
    path.write_text('{"hello": 1}')
    with pytest.raises(ImportFormatError):
        load_seed_file(path, "https://app.example.com")


async def test_imported_har_reaches_a_page_nothing_links_to(tmp_path):
    test_login = sys.modules.get("test_login_and_auth")
    if test_login is None:
        sys.path.insert(0, str(Path(__file__).parent))
        import test_login_and_auth as test_login
    from sentinel_dast.core.scanner_engine import ScannerEngine

    bench = test_login._bench()
    with bench.LabServer() as lab:
        har = tmp_path / "s.har"
        har.write_text(
            json.dumps(
                _har(
                    {"method": "GET", "url": f"{lab.base}/vuln/xss?q=hello"},
                    {"method": "GET", "url": "http://off-scope.example/?q=1"},
                )
            )
        )
        engine = ScannerEngine(Config(), license_manager=bench._lab_license(tmp_path))
        engine.config.validate_target = lambda url: url.startswith(lab.base)
        engine.import_files = [str(har)]
        results = await engine.scan_target(f"{lab.base}/", ["xss_scanner"])
    xss = next(r for r in results if r.module_name == "xss_scanner")
    urls = [str(v["evidence"] if isinstance(v, dict) else v.evidence) for v in xss.vulnerabilities]
    assert any("/vuln/xss" in u for u in urls), xss.details
    assert not any("off-scope.example" in u for u in urls)
