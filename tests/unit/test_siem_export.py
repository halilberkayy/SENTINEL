"""SIEM export: Splunk HEC, Elasticsearch bulk and JSON-lines sinks."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from sentinel_dast.core.siem import build_events, export_findings, write_jsonl

RESULTS = [
    {
        "module_name": "xss_scanner",
        "vulnerabilities": [
            {
                "title": "Reflected XSS in q",
                "severity": "high",
                "type": "xss",
                "cwe_id": "CWE-79",
                "cvss_score": 6.1,
                "evidence": {"url": "https://app.example.com/search?q=1"},
            }
        ],
    },
    {"module_name": "headers_scanner", "vulnerabilities": [{"title": "Missing CSP", "severity": "low"}]},
]


@pytest.fixture
async def fake_siem():
    seen: list[dict] = []

    async def splunk(request: web.Request) -> web.Response:
        seen.append({"path": request.path, "auth": request.headers.get("Authorization"), "body": await request.text()})
        return web.json_response({"text": "Success", "code": 0})

    async def elastic(request: web.Request) -> web.Response:
        body = await request.text()
        seen.append(
            {
                "path": request.path,
                "auth": request.headers.get("Authorization"),
                "type": request.headers.get("Content-Type"),
                "body": body,
            }
        )
        docs = body.strip().split("\n")[1::2]
        items = [{"create": {"status": 201}} for _ in docs]
        items[-1] = {"create": {"status": 400, "error": {"type": "mapper_parsing_exception"}}}
        return web.json_response({"errors": True, "items": items})

    app = web.Application()
    app.router.add_post("/services/collector/event", splunk)
    app.router.add_post("/{index}/_bulk", elastic)
    server = TestServer(app)
    await server.start_server()
    yield f"http://127.0.0.1:{server.port}", seen
    await server.close()


def test_events_follow_ecs_names():
    events = build_events(RESULTS, "https://app.example.com", scan_id="s1")
    assert len(events) == 2
    xss = events[0]
    assert xss["event"]["category"] == ["vulnerability"] and xss["event"]["severity"] == 3
    assert xss["vulnerability"]["reference"] == "CWE-79" and xss["vulnerability"]["score"]["base"] == 6.1
    assert xss["url"]["full"] == "https://app.example.com/search?q=1"
    assert xss["sentinel"] == {
        "scan_id": "s1",
        "target": "https://app.example.com",
        "module": "xss_scanner",
        "confidence": "firm",
    }


async def test_splunk_and_elastic_receive_the_documented_formats(fake_siem, tmp_path):
    base, seen = fake_siem
    env = {
        "SENTINEL_SPLUNK_HEC_URL": base,
        "SENTINEL_SPLUNK_HEC_TOKEN": "hec-token-value",
        "SENTINEL_SPLUNK_INDEX": "security",
        "SENTINEL_ELASTIC_URL": base,
        "SENTINEL_ELASTIC_API_KEY": "es-key-value",
        "SENTINEL_SIEM_JSONL": str(tmp_path / "out" / "findings.jsonl"),
    }
    status = await export_findings(RESULTS, "https://app.example.com", scan_id="s1", env=env)

    assert status["splunk"] == "sent 2"
    assert status["elastic"] == "partial (1 sent, 1 rejected)"
    assert status["jsonl"] == "written 2"
    assert not any("token-value" in v or "key-value" in v for v in status.values())

    splunk = next(r for r in seen if r["path"] == "/services/collector/event")
    assert splunk["auth"] == "Splunk hec-token-value"
    packets = [json.loads(line) for line in splunk["body"].split("\n")]
    assert {p["sourcetype"] for p in packets} == {"sentinel:finding"} and packets[0]["index"] == "security"
    assert packets[0]["event"]["vulnerability"]["description"] == "Reflected XSS in q"

    bulk = next(r for r in seen if r["path"].endswith("/_bulk"))
    assert bulk["path"] == "/logs-sentinel.findings-default/_bulk"
    assert bulk["auth"] == "ApiKey es-key-value" and bulk["type"] == "application/x-ndjson"
    assert bulk["body"].endswith("\n")
    lines = bulk["body"].strip().split("\n")
    assert lines[0::2] == ['{"create":{}}', '{"create":{}}']


async def test_unreachable_sink_reports_failure_instead_of_raising():
    env = {"SENTINEL_SPLUNK_HEC_URL": "http://127.0.0.1:9", "SENTINEL_SPLUNK_HEC_TOKEN": "x"}
    status = await export_findings(RESULTS, "https://app.example.com", env=env)
    assert status["splunk"].startswith("failed")


async def test_nothing_configured_or_nothing_found():
    assert await export_findings(RESULTS, "https://app.example.com", env={}) == {}
    assert await export_findings([], "https://app.example.com", env={"SENTINEL_SIEM_JSONL": "/x"}) == {}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_jsonl_is_owner_only_and_appends(tmp_path):
    path = tmp_path / "f.jsonl"
    events = build_events(RESULTS, "https://app.example.com")
    write_jsonl(events, path)
    write_jsonl(events, path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert len(path.read_text().splitlines()) == 4
