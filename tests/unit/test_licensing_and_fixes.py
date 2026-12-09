"""Tests for Ed25519 offensive licensing, real distributed worker execution, persistent scan store, and web gating."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sentinel_dast.core.config import Config
from sentinel_dast.core.distributed_scanner import DistributedScanner, JobStatus, ScanJob, Worker, WorkerStatus
from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.scan_repository import FileScanStore
from sentinel_dast.core.scanner_engine import MODULE_REGISTRY, ScannerEngine, ScanResult
from sentinel_dast.core.security.licensing import (
    DEFENSIVE_MODULES,
    OFFENSIVE_MODULES,
    LicenseManager,
    generate_keypair,
    is_offensive_module,
    issue_license,
    verify_license_token,
)
from sentinel_dast.plugins.example_plugin import ExampleScannerPlugin


def test_module_tier_classification_complete_and_disjoint():
    """Every registered module is classified into either defensive or offensive with zero overlap."""
    assert DEFENSIVE_MODULES.isdisjoint(OFFENSIVE_MODULES)
    all_classified = DEFENSIVE_MODULES | OFFENSIVE_MODULES
    missing = set(MODULE_REGISTRY.keys()) - all_classified
    assert not missing, f"Unclassified modules: {missing}"
    assert is_offensive_module("sqli_scanner")
    assert is_offensive_module("nmap_scanner")
    assert not is_offensive_module("headers_scanner")
    assert not is_offensive_module("recon_scanner")


def test_ed25519_license_issue_verify_and_tamper_rejection():
    priv_pem, pub_pem = generate_keypair()
    token = issue_license(
        private_key_pem=priv_pem,
        holder_name="Ada Lovelace",
        holder_email="ada@secops.example",
        organization="SecOps Lab",
        expires_days=90,
        allowed_domains=["example.com", "*.staging.example.com"],
        tier="offensive",
    )

    info = verify_license_token(token, pub_pem, target_url="https://api.staging.example.com/v1")
    assert info.holder_name == "Ada Lovelace"
    assert info.holder_email == "ada@secops.example"
    assert info.tier == "offensive"
    assert info.days_remaining >= 88

    # Domain scope enforcement
    with pytest.raises(LicenseError, match="outside the authorized scope"):
        verify_license_token(token, pub_pem, target_url="https://unauthorized.org")

    # Tampered payload must fail signature verification
    prefix, payload_b64, sig_b64 = token.split(".")
    padding = "=" * (-len(payload_b64) % 4)
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding))
    payload["holder_name"] = "Attacker"
    tampered_payload = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    tampered_token = f"{prefix}.{tampered_payload}.{sig_b64}"
    with pytest.raises(LicenseError, match="signature verification failed"):
        verify_license_token(tampered_token, pub_pem)

    # Wrong public key must fail
    _, other_pub = generate_keypair()
    with pytest.raises(LicenseError, match="signature verification failed"):
        verify_license_token(token, other_pub)


def test_license_expiration_and_revocation(tmp_path):
    priv_pem, pub_pem = generate_keypair()
    revocation_file = tmp_path / "revoked.json"
    lic_file = tmp_path / "sentinel.lic"

    token = issue_license(
        private_key_pem=priv_pem,
        holder_name="Grace Hopper",
        holder_email="grace@secops.example",
        organization="Navy Cyber",
        expires_days=30,
        license_id="LIC-TEST001",
    )

    mgr = LicenseManager(public_key_pem=pub_pem, license_file=lic_file, revocation_file=revocation_file)
    info = mgr.activate(token)
    assert info.license_id == "LIC-TEST001"
    assert mgr.get_status()["licensed"] is True

    # Revoke and verify rejection
    mgr.revoke_license("LIC-TEST001", reason="Key compromised")
    assert mgr.get_status()["licensed"] is False
    with pytest.raises(LicenseError, match="revoked"):
        mgr.verify()

    # Expired token test
    past = datetime.now(UTC) - timedelta(days=5)
    with patch("sentinel_dast.core.security.licensing.datetime") as mock_dt:
        mock_dt.now.return_value = past
        mock_dt.fromisoformat.side_effect = datetime.fromisoformat
        expired_token = issue_license(
            private_key_pem=priv_pem,
            holder_name="Old User",
            holder_email="old@secops.example",
            organization="Lab",
            expires_days=1,
        )
    with pytest.raises(LicenseError, match="expired"):
        verify_license_token(expired_token, pub_pem)


@pytest.mark.asyncio
async def test_scanner_engine_gates_offensive_modules_only(tmp_path, monkeypatch):
    priv_pem, pub_pem = generate_keypair()
    unlicensed_mgr = LicenseManager(
        public_key_pem=pub_pem,
        license_file=tmp_path / "missing.lic",
        revocation_file=tmp_path / "revoked.json",
    )
    monkeypatch.delenv("SENTINEL_LICENSE_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_LICENSE_FILE", raising=False)

    engine = ScannerEngine(Config(), license_manager=unlicensed_mgr)
    monkeypatch.setattr(engine.config, "validate_target", lambda u: True)

    # Offensive module without license must raise LicenseError immediately
    with pytest.raises(LicenseError, match="sqli_scanner"):
        await engine.scan_target("https://example.com", module_names=["sqli_scanner"])

    # 3rd-party offensive tool check
    with pytest.raises(LicenseError, match="nmap"):
        unlicensed_mgr.require_offensive_tool("nmap", "https://example.com")

    # Defensive module requires no license
    assert unlicensed_mgr.require_offensive_license(["headers_scanner", "recon_scanner"], "https://example.com") is None

    # With valid license, offensive module and tools pass gate
    token = issue_license(priv_pem, "Authorized Pro", "pro@sec.example", "RedTeam Inc", expires_days=30)
    licensed_mgr = LicenseManager(
        public_key_pem=pub_pem, license_token=token, revocation_file=tmp_path / "revoked.json"
    )
    assert licensed_mgr.require_offensive_license(["sqli_scanner", "nmap_scanner"], "https://example.com") is not None
    assert licensed_mgr.require_offensive_tool("nmap", "https://example.com") is not None


@pytest.mark.asyncio
async def test_distributed_scanner_uses_real_scan_target():
    """DistributedScanner._execute_local_job invokes real ScannerEngine.scan_target (no simulated sleep)."""
    fake_engine = MagicMock()
    fake_engine.scan_target = AsyncMock(
        return_value=[
            ScanResult(
                module_name="headers_scanner",
                status="Vulnerable",
                details="Missing HSTS",
                vulnerabilities=[{"title": "Missing HSTS", "severity": "medium"}],
            )
        ]
    )

    dist = DistributedScanner(scanner_engine=fake_engine)
    worker_id = await dist.register_worker("local-1", ["headers_scanner"], address="")
    job_id = await dist.submit_scan("https://example.com", ["headers_scanner"])

    worker = dist.worker_manager.workers[worker_id]
    job = dist.job_queue.jobs[job_id]
    await dist._execute_local_job(worker, job)

    fake_engine.scan_target.assert_awaited_once_with("https://example.com", module_names=["headers_scanner"])
    results = await dist.get_job_results(job_id)
    assert results is not None
    assert results["status"] == "completed"
    assert len(results["vulnerabilities"]) == 1
    assert dist.job_queue.jobs[job_id].status == JobStatus.COMPLETED


@pytest.mark.asyncio
async def test_distributed_scanner_remote_worker_http_dispatch():
    """DistributedScanner._send_to_remote_worker posts real JSON over aiohttp (no simulated sleep)."""
    dist = DistributedScanner()
    worker = Worker(
        id="w-remote",
        name="remote-1",
        status=WorkerStatus.IDLE,
        address="http://worker.internal:9000",
        capabilities=["headers_scanner"],
    )
    dist.worker_manager.workers[worker.id] = worker
    job = ScanJob(id="job-1", target_url="https://example.com", modules=["headers_scanner"], status=JobStatus.PENDING)
    dist.job_queue.jobs[job.id] = job

    mock_resp = AsyncMock()
    mock_resp.status = 200
    mock_resp.json = AsyncMock(return_value={"status": "completed", "vulnerabilities": [{"title": "Test"}]})
    mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_resp.__aexit__ = AsyncMock(return_value=False)

    mock_session = MagicMock()
    mock_session.post = MagicMock(return_value=mock_resp)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=False)

    with patch("sentinel_dast.core.distributed_scanner.aiohttp.ClientSession", return_value=mock_session):
        await dist._send_to_remote_worker(worker, job)

    mock_session.post.assert_called_once()
    call_args = mock_session.post.call_args
    assert call_args[0][0] == "http://worker.internal:9000/api/v1/worker/execute"
    assert dist.job_queue.jobs[job.id].status == JobStatus.COMPLETED
    assert len(dist.job_queue.results[job.id]["vulnerabilities"]) == 1


def test_file_scan_store_persists_across_restarts(tmp_path):
    store_file = tmp_path / "scans.json"
    store1 = FileScanStore(store_file)
    store1.save_scan("scan-1", {"scan_id": "scan-1", "url": "https://example.com", "vulnerability_count": 2})

    # Reload in a brand-new instance
    store2 = FileScanStore(store_file)
    loaded = store2.get_scan("scan-1")
    assert loaded is not None
    assert loaded["url"] == "https://example.com"
    assert loaded["vulnerability_count"] == 2
    assert store2.delete_scan("scan-1") is True
    assert FileScanStore(store_file).get_scan("scan-1") is None


@pytest.mark.asyncio
async def test_http_posture_plugin_real_header_inspection():
    """ExampleScannerPlugin inspects live HTTP response headers instead of returning a hardcoded fake finding."""
    plugin = ExampleScannerPlugin()
    await plugin.initialize({"timeout": 5})

    mock_resp = AsyncMock()
    mock_resp.status = 200
    mock_resp.url = "https://example.com"
    mock_resp.headers = {"Server": "nginx/1.24.0", "X-Content-Type-Options": "nosniff"}
    mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_resp.__aexit__ = AsyncMock(return_value=False)

    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_resp)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=False)

    with patch("sentinel_dast.plugins.example_plugin.aiohttp.ClientSession", return_value=mock_session):
        result = await plugin.scan("https://example.com")

    assert result["status"] == "completed"
    titles = [v["title"] for v in result["vulnerabilities"]]
    assert "Missing Security Header: strict-transport-security" in titles
    assert "Missing Security Header: content-security-policy" in titles
    assert "Missing Security Header: x-content-type-options" not in titles
    assert "Server Information Disclosure via 'server'" in titles
