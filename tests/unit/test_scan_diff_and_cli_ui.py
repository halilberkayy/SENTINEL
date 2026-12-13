"""Unit tests for Scan Diff regression engine, Export API, and Enterprise CLI dynamic catalog."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinel_dast.cli.display import ALL_MODULES, MODULE_MAP, build_module_catalog
from sentinel_dast.core.scan_diff import diff_scans
from sentinel_dast.core.scanner_engine import MODULE_REGISTRY
from sentinel_dast.web.app import app, scan_manager


def test_dynamic_cli_catalog_covers_all_registered_modules():
    catalog = build_module_catalog()
    assert len(catalog) == len(MODULE_REGISTRY)
    assert len(MODULE_MAP) == len(MODULE_REGISTRY)
    assert set(ALL_MODULES) == set(MODULE_REGISTRY.keys())
    tiers = {tier for _, _, tier in catalog}
    assert tiers == {"defensive", "offensive"}


def test_diff_scans_detects_new_resolved_and_persistent():
    baseline = {
        "scan_id": "scan-a",
        "url": "https://app.example.com",
        "results": [
            {
                "module": "headers_scanner",
                "vulnerabilities": [
                    {
                        "title": "Missing HSTS",
                        "severity": "high",
                        "cwe_id": "CWE-693",
                        "evidence": {"url": "https://app.example.com"},
                    },
                    {
                        "title": "Missing CSP",
                        "severity": "medium",
                        "cwe_id": "CWE-693",
                        "evidence": {"url": "https://app.example.com"},
                    },
                ],
            }
        ],
    }
    current = {
        "scan_id": "scan-b",
        "url": "https://app.example.com",
        "results": [
            {
                "module": "headers_scanner",
                "vulnerabilities": [
                    {
                        "title": "Missing CSP",
                        "severity": "medium",
                        "cwe_id": "CWE-693",
                        "evidence": {"url": "https://app.example.com"},
                    },
                    {
                        "title": "Server Banner Leak",
                        "severity": "low",
                        "cwe_id": "CWE-200",
                        "evidence": {"url": "https://app.example.com"},
                    },
                ],
            }
        ],
    }

    report = diff_scans(baseline, current)
    assert report["trend"] == "improved"
    assert report["risk_delta"] == -5  # -6 (high resolved) + 1 (low new)
    assert report["summary"]["new_count"] == 1
    assert report["summary"]["resolved_count"] == 1
    assert report["summary"]["persistent_count"] == 1
    assert report["resolved_findings"][0]["title"] == "Missing HSTS"
    assert report["new_findings"][0]["title"] == "Server Banner Leak"


def test_web_scan_diff_and_export_endpoints():
    scan_manager.save_scan_results(
        "test-diff-1",
        "https://app.example.com",
        ["headers_scanner"],
        [
            {
                "module": "headers_scanner",
                "status": "Vulnerable",
                "vulnerabilities": [{"title": "Missing HSTS", "severity": "high", "cwe_id": "CWE-693"}],
            }
        ],
    )
    scan_manager.save_scan_results(
        "test-diff-2",
        "https://app.example.com",
        ["headers_scanner"],
        [{"module": "headers_scanner", "status": "Clean", "vulnerabilities": []}],
    )

    client = TestClient(app, base_url="http://127.0.0.1")

    diff_resp = client.get("/api/scans/diff/test-diff-1/test-diff-2")
    assert diff_resp.status_code == 200
    body = diff_resp.json()
    assert body["trend"] == "improved"
    assert body["summary"]["resolved_count"] == 1

    for fmt, expected_ct in (
        ("json", "application/json"),
        ("sarif", "application/sarif+json"),
        ("md", "text/markdown"),
        ("html", "text/html"),
    ):
        exp = client.get(f"/api/scans/test-diff-1/export?format={fmt}")
        assert exp.status_code == 200
        assert expected_ct in exp.headers["content-type"]
        assert "attachment;" in exp.headers.get("content-disposition", "")

    # Cleanup
    scan_manager.store.delete_scan("test-diff-1")
    scan_manager.store.delete_scan("test-diff-2")
