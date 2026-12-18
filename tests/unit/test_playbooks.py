"""Unit tests for the Autonomous Corporate Assessment Playbook Engine, CLI, and Web API."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sentinel_dast.core.config import Config
from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.playbooks import CORPORATE_PLAYBOOKS, PlaybookRunner, get_playbook, list_playbooks
from sentinel_dast.core.scanner_engine import MODULE_REGISTRY, ScanResult
from sentinel_dast.core.security.licensing import LicenseManager, generate_keypair, issue_license
from sentinel_dast.web.app import app


def test_all_corporate_playbooks_reference_valid_modules_and_tiers():
    # Four defensive, four licensed, plus the bounty end-to-end playbook.
    assert len(CORPORATE_PLAYBOOKS) == 9
    defensive_count = 0
    offensive_count = 0
    for pb in CORPORATE_PLAYBOOKS.values():
        assert len(pb.stages) >= 2
        for mid in pb.all_modules:
            assert mid in MODULE_REGISTRY, f"Playbook {pb.id} references unknown module {mid}"
        if pb.requires_license:
            offensive_count += 1
        else:
            defensive_count += 1
    assert defensive_count == 4
    assert offensive_count == 5  # 4 pentests + bounty_recon_to_report


@pytest.mark.asyncio
async def test_playbook_runner_enforces_license_and_executes_stages_sequentially(tmp_path: Path, monkeypatch):
    priv_pem, pub_pem = generate_keypair()
    monkeypatch.delenv("SENTINEL_LICENSE_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_LICENSE_FILE", raising=False)
    monkeypatch.setenv("SENTINEL_EVIDENCE_DIR", str(tmp_path / "vault"))

    unlicensed_mgr = LicenseManager(
        public_key_pem=pub_pem,
        license_file=tmp_path / "missing.lic",
        revocation_file=tmp_path / "revoked.json",
    )

    # Offensive playbook without license must fail fast before Stage 1
    runner_unlicensed = PlaybookRunner(config=Config(), license_manager=unlicensed_mgr)
    with pytest.raises(LicenseError):
        await runner_unlicensed.run("corporate_web_pentest", "https://example.com")

    # Defensive playbook runs sequentially without license
    stage_order: list[str] = []
    events: list[str] = []

    def fake_engine_factory(cfg, lm):
        eng = MagicMock()

        async def fake_scan_target(url, module_names=None):
            stage_order.append(",".join(module_names or []))
            return [
                ScanResult(
                    module_name=(module_names or ["recon_scanner"])[0],
                    status="Vulnerable",
                    details="Test finding",
                    vulnerabilities=[
                        {
                            "title": "Missing HSTS",
                            "severity": "medium",
                            "cwe_id": "CWE-693",
                            "evidence": {"url": url, "header": "hsts"},
                            "remediation": "Add HSTS header",
                        }
                    ],
                    evidence={"server": "Next.js"},
                )
            ]

        eng.scan_target = AsyncMock(side_effect=fake_scan_target)
        return eng

    runner_def = PlaybookRunner(config=Config(), license_manager=unlicensed_mgr, engine_factory=fake_engine_factory)
    report = await runner_def.run(
        "api_posture_review",
        "https://api.example.com",
        event_callback=lambda ev: events.append(ev["type"]),
    )

    assert report["status"] == "completed"
    assert len(stage_order) == len(get_playbook("api_posture_review").stages)
    assert events[0] == "playbook_start"
    assert events[-1] == "playbook_complete"
    assert report["total_vulnerabilities"] >= 1
    assert report["critic_summary"] is not None
    assert report["defensive_rules"] is not None
    assert report["evidence_id"] is not None

    # Active-tier playbook passes the gate with a license
    token = issue_license(priv_pem, "Authorized Pentester", "pro@sec.example", "RedTeam", expires_days=30)
    licensed_mgr = LicenseManager(
        public_key_pem=pub_pem, license_token=token, revocation_file=tmp_path / "revoked.json"
    )
    runner_lic = PlaybookRunner(config=Config(), license_manager=licensed_mgr, engine_factory=fake_engine_factory)
    lic_report = await runner_lic.run("corporate_web_pentest", "https://example.com")
    assert lic_report["status"] == "completed"
    assert len(lic_report["stages"]) == 3


def test_playbook_api_list_and_license_gate():
    client = TestClient(app, base_url="http://127.0.0.1")
    res = client.get("/api/playbooks")
    assert res.status_code == 200
    body = res.json()
    assert body["count"] == len(CORPORATE_PLAYBOOKS)
    assert len(list_playbooks()) == len(CORPORATE_PLAYBOOKS)

    detail = client.get("/api/playbooks/corporate_perimeter_audit")
    assert detail.status_code == 200
    assert detail.json()["requires_license"] is False

    # Unlicensed offensive playbook run returns HTTP 403
    run_resp = client.post("/api/playbooks/corporate_web_pentest/run", json={"url": "https://example.com"})
    assert run_resp.status_code == 403
