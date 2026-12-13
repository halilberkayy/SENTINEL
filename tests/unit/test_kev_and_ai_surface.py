"""Unit tests for 2025/2026 CISA KEV Advisory Engine and Passive AI/LLM Surface Scanner."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel_dast.blueteam.kev_tracker import OWASP_2025_STANDARDS, match_technologies_against_kev
from sentinel_dast.core.config import Config
from sentinel_dast.core.security.licensing import DEFENSIVE_MODULES, is_offensive_module
from sentinel_dast.modules.ai_surface_scanner import AISurfaceScanner
from sentinel_dast.web.app import app


def test_ai_surface_scanner_is_defensive_free():
    assert "ai_surface_scanner" in DEFENSIVE_MODULES
    assert not is_offensive_module("ai_surface_scanner")


def test_kev_2025_2026_technology_matching():
    res = match_technologies_against_kev(["FortiOS 7.4", "Next.js 14.2", "Apache Roller"])
    cves = {a["cve_id"] for a in res["advisories"]}
    assert "CVE-2025-25249" in cves
    assert "CVE-2025-29927" in cves
    assert "CVE-2026-129448" in cves
    assert res["match_count"] >= 3


@pytest.mark.asyncio
async def test_ai_surface_scanner_detects_exposed_llm_and_metrics():
    class _FakeHTTP:
        async def get(self, url):
            if url.endswith("/v1/models"):
                return SimpleNamespace(
                    status=200,
                    headers={"Content-Type": "application/json"},
                    text_content='{"object": "list", "data": [{"id": "gpt-internal"}]}',
                )
            if url.endswith("/metrics"):
                return SimpleNamespace(
                    status=200,
                    headers={"Content-Type": "text/plain"},
                    text_content="# HELP process_cpu_seconds_total Total user and system CPU time",
                )
            if url.endswith("/"):
                return SimpleNamespace(status=200, headers={"Content-Type": "text/html"}, text_content="<html></html>")
            return SimpleNamespace(status=404, headers={}, text_content="Not Found")

    scanner = AISurfaceScanner(Config(), _FakeHTTP())
    result = await scanner.scan("https://ai.example.com")
    assert result["status"] == "Vulnerable"
    titles = [v["title"] for v in result["vulnerabilities"]]
    assert any("OpenAI-Compatible LLM Models" in t for t in titles)
    assert any("Prometheus /metrics" in t for t in titles)
    assert any("Cross-Origin Isolation" in t for t in titles)


def test_kev_and_owasp_2025_api_endpoints():
    client = TestClient(app, base_url="http://127.0.0.1")
    adv = client.get("/api/v1/blueteam/kev/advisories")
    assert adv.status_code == 200
    assert len(adv.json()["baseline_2025_2026"]) >= 6

    match = client.post("/api/v1/blueteam/kev/match", json={"technologies": ["Ivanti Connect Secure"]})
    assert match.status_code == 200
    assert match.json()["match_count"] >= 1

    std = client.get("/api/v1/blueteam/standards/owasp-2025")
    assert std.status_code == 200
    assert len(std.json()["web_top_10_2025"]) == len(OWASP_2025_STANDARDS["web_top_10_2025"]) == 10
    assert len(std.json()["llm_top_10_2025"]) == 10
