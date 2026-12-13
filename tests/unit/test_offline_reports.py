"""Unit tests for direct offline (no-AI) PDF, Markdown, and Plain Text report exports."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinel_dast.reporting.offline_report import (
    _build_minimal_pdf,
    render_markdown_report,
    render_pdf_report,
    render_plain_txt_report,
)
from sentinel_dast.web.app import app as dashboard_app
from sentinel_dast.web.app import scan_manager


def _sample_scan() -> dict:
    return {
        "scan_id": "scan-offline-001",
        "url": "https://example.com/app",
        "completed_at": "2026-12-09T12:00:00Z",
        "results": [
            {
                "module": "headers_scanner",
                "status": "completed",
                "vulnerabilities": [
                    {
                        "title": "Missing Content-Security-Policy Header",
                        "severity": "high",
                        "type": "missing_csp",
                        "cwe_id": "CWE-693",
                        "cvss_score": 6.5,
                        "description": "Response does not include a Content-Security-Policy header.",
                        "remediation": "Configure a strict Content-Security-Policy header.",
                    },
                    {
                        "title": "Server Banner Disclosed",
                        "severity": "info",
                        "type": "info_disclosure",
                        "cwe_id": "CWE-200",
                        "description": "Server header exposes software version.",
                        "remediation": "Disable server tokens in reverse proxy config.",
                    },
                ],
            }
        ],
    }


def test_offline_renderers_produce_txt_md_and_pdf_without_ai() -> None:
    scan = _sample_scan()

    txt = render_plain_txt_report(scan)
    assert "OFFLINE / NO AI" in txt
    assert "Missing Content-Security-Policy Header" in txt
    assert "CWE-693" in txt

    md = render_markdown_report(scan)
    assert "# SENTINEL Security Report" in md
    assert "| 0 | 1 | 0 | 0 | 1 |" in md
    assert "Missing Content-Security-Policy Header" in md

    pdf = render_pdf_report(scan)
    assert pdf.startswith(b"%PDF-")
    assert b"%%EOF" in pdf

    minimal_pdf = _build_minimal_pdf(txt)
    assert minimal_pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in minimal_pdf


def test_export_endpoint_serves_pdf_md_txt_with_ai_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SENTINEL_WEB_ALLOW_REMOTE",
        "SENTINEL_WEB_REQUIRE_AUTH",
        "SENTINEL_WEB_AUTH_TOKEN",
        "SENTINEL_JWT_SECRET",
        "JWT_SECRET_KEY",
        "SENTINEL_AI_OPT_IN",
        "GOOGLE_AI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    scan = _sample_scan()
    scan_manager.last_scan_results[scan["scan_id"]] = scan
    try:
        client = TestClient(dashboard_app, base_url="http://127.0.0.1")

        pdf_resp = client.get(f"/api/scans/{scan['scan_id']}/export?format=pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"].startswith("application/pdf")
        assert f'sentinel_{scan["scan_id"]}.pdf' in pdf_resp.headers["content-disposition"]
        assert pdf_resp.content.startswith(b"%PDF-")

        md_resp = client.get(f"/api/scans/{scan['scan_id']}/export?format=md")
        assert md_resp.status_code == 200
        assert md_resp.headers["content-type"].startswith("text/markdown")
        assert "Missing Content-Security-Policy Header" in md_resp.text

        txt_resp = client.get(f"/api/scans/{scan['scan_id']}/export?format=txt")
        assert txt_resp.status_code == 200
        assert txt_resp.headers["content-type"].startswith("text/plain")
        assert "OFFLINE / NO AI" in txt_resp.text
        assert "Missing Content-Security-Policy Header" in txt_resp.text
    finally:
        scan_manager.last_scan_results.pop(scan["scan_id"], None)
