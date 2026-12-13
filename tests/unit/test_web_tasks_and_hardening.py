"""Dashboard background jobs, one-time WebSocket tickets and owner-only data files."""

import importlib
import json
import os
import stat

import pytest
from fastapi.testclient import TestClient

from sentinel_dast.core.scan_repository import FileScanStore, InMemoryScanStore
from sentinel_dast.core.scanner_engine import ScanResult
from sentinel_dast.utils.private_files import write_private_bytes, write_private_text

tasks = importlib.import_module("sentinel_dast.web.tasks")
security = importlib.import_module("sentinel_dast.web.security")
web = importlib.import_module("sentinel_dast.web.app")

POSIX = os.name == "posix"


@pytest.fixture
def events(monkeypatch):
    """Capture broadcasts and keep scan results in memory."""
    sent: list[dict] = []

    async def broadcast(data):
        sent.append(data)

    monkeypatch.setattr(tasks.scan_manager, "broadcast", broadcast)
    monkeypatch.setattr(tasks.scan_manager, "store", InMemoryScanStore())
    monkeypatch.setattr(tasks.scan_manager, "active_scans", {})
    return sent


# ── run_scan_task ─────────────────────────────────────────────────────


async def test_run_scan_task_saves_results_and_broadcasts(monkeypatch, events):
    vuln = {"title": "Reflected XSS", "severity": "high", "type": "xss", "evidence": {"url": "https://t.test/?q=1"}}
    results = [ScanResult(module_name="xss_scanner", status="Completed", details="", vulnerabilities=[vuln])]

    async def scan_target(url, modules, progress_callback=None, result_callback=None, auto=False):
        assert (url, modules, auto) == ("https://t.test/", ["xss_scanner"], True)
        await result_callback(results[0])
        return results

    async def no_cve_alerts(results, url):
        return []

    monkeypatch.setattr(tasks.scan_manager.engine, "scan_target", scan_target)
    monkeypatch.setattr("sentinel_dast.core.alerting.classify_alerts", lambda results, url: [])
    monkeypatch.setattr("sentinel_dast.core.cve.cve_alerts_from_results", no_cve_alerts)
    tasks.scan_manager.active_scans["s1"] = {"status": "queued"}

    await tasks.run_scan_task("s1", "https://t.test/", ["xss_scanner"], auto=True)

    state = tasks.scan_manager.active_scans["s1"]
    assert state["status"] == "completed" and state["progress"] == 100
    saved = tasks.scan_manager.get_scan_results("s1")
    assert saved["vulnerability_count"] == 1
    finding = saved["results"][0]["vulnerabilities"][0]
    assert finding["confidence"] == "firm"  # default filled in
    assert finding["cvss_score"] == 0
    kinds = [e["type"] for e in events]
    assert kinds[0] == "module_result" and kinds[-1] == "complete"
    assert "alerts" not in kinds


async def test_run_scan_task_reports_engine_failure(monkeypatch, events):
    async def boom(*args, **kwargs):
        raise RuntimeError("target unreachable")

    monkeypatch.setattr(tasks.scan_manager.engine, "scan_target", boom)
    tasks.scan_manager.active_scans["s2"] = {"status": "queued"}

    await tasks.run_scan_task("s2", "https://t.test/", ["headers"])

    assert tasks.scan_manager.active_scans["s2"]["status"] == "failed"
    assert tasks.scan_manager.active_scans["s2"]["error"] == "target unreachable"
    assert events[-1] == {"type": "error", "scan_id": "s2", "message": "target unreachable"}


async def test_alerting_failure_does_not_fail_the_scan(monkeypatch, events):
    async def scan_target(*args, **kwargs):
        return []

    def broken(results, url):
        raise ValueError("webhook config broken")

    monkeypatch.setattr(tasks.scan_manager.engine, "scan_target", scan_target)
    monkeypatch.setattr("sentinel_dast.core.alerting.classify_alerts", broken)

    await tasks.run_scan_task("s3", "https://t.test/", [])
    assert events[-1]["type"] == "complete"


# ── _run_playbook_task ────────────────────────────────────────────────


async def test_playbook_task_tracks_stages_and_saves(monkeypatch, events):
    from sentinel_dast.core import playbooks

    async def fake_run(self, playbook_id, url, event_callback=None, run_id=None, scope_domains=None):
        await event_callback({"type": "playbook_start", "state": {"status": "running", "stages": [{}, {}]}})
        await event_callback(
            {"type": "playbook_stage_complete", "stage_index": 1, "stage": {"name": "s2"}, "total_vulnerabilities": 3}
        )
        assert tasks.playbook_runs[run_id]["stages"][1] == {"name": "s2"}
        assert tasks.playbook_runs[run_id]["total_vulnerabilities"] == 3
        return {"status": "completed", "results": [{"module": "m", "vulnerabilities": []}]}

    monkeypatch.setattr(playbooks.PlaybookRunner, "run", fake_run)
    await tasks._run_playbook_task("run-1", "corporate_perimeter_audit", "https://t.test/", ["t.test"])

    assert tasks.playbook_runs["run-1"]["status"] == "completed"
    assert tasks.scan_manager.get_scan_results("run-1")["url"] == "https://t.test/"
    assert [e["type"] for e in events] == ["playbook_start", "playbook_stage_complete"]


async def test_playbook_task_failure_is_recorded(monkeypatch, events):
    from sentinel_dast.core import playbooks

    async def fail(self, *args, **kwargs):
        raise PermissionError("license required")

    monkeypatch.setattr(playbooks.PlaybookRunner, "run", fail)
    tasks.playbook_runs["run-2"] = {"status": "running", "stages": []}

    await tasks._run_playbook_task("run-2", "unknown-playbook", "https://t.test/", [])

    assert tasks.playbook_runs["run-2"]["status"] == "failed"
    assert events[-1]["type"] == "playbook_error"


# ── _run_tool_task ────────────────────────────────────────────────────


class _FakeClient:
    instances: list["_FakeClient"] = []

    def __init__(self, *args, **kwargs):
        self.scope = None
        self.closed = False
        _FakeClient.instances.append(self)

    def bind_scope(self, url):
        self.scope = url

    async def start(self):
        pass

    async def close(self):
        self.closed = True


@pytest.fixture
def fake_client(monkeypatch):
    _FakeClient.instances = []
    monkeypatch.setattr("sentinel_dast.core.http_client.HTTPClient", _FakeClient)
    return _FakeClient


async def test_tool_task_passes_options_and_binds_scope(monkeypatch, events, fake_client):
    calls = {}

    class FakeNuclei:
        def __init__(self, config, http_client):
            pass

        async def scan(self, target, severity=None, tags=None):
            calls.update(target=target, severity=severity, tags=tags)
            return {"status": "Completed", "vulnerabilities": []}

    monkeypatch.setattr("sentinel_dast.modules.nuclei_scanner.NucleiScanner", FakeNuclei)
    tasks.scan_manager.active_scans["t1"] = {"status": "running"}

    await tasks._run_tool_task("t1", "nuclei", "t.test", profile="high", options={"tags": "cve"})

    assert calls == {"target": "t.test", "severity": "high", "tags": "cve"}
    client = fake_client.instances[0]
    assert client.scope == "https://t.test" and client.closed
    assert tasks.scan_manager.active_scans["t1"]["status"] == "completed"
    assert events[-1]["type"] == "tool_complete"


async def test_tool_task_closes_client_when_tool_fails(monkeypatch, events, fake_client):
    class BrokenFfuf:
        def __init__(self, config, http_client):
            pass

        async def scan(self, target, wordlist=None, threads=20):
            assert threads == 5
            raise FileNotFoundError("ffuf not installed")

    monkeypatch.setattr("sentinel_dast.modules.ffuf_scanner.FFufScanner", BrokenFfuf)
    tasks.scan_manager.active_scans["t2"] = {"status": "running"}

    await tasks._run_tool_task("t2", "ffuf", "https://t.test/FUZZ", options={"threads": "5"})

    assert fake_client.instances[0].closed
    assert tasks.scan_manager.active_scans["t2"]["status"] == "failed"
    assert events[-1] == {"type": "tool_error", "scan_id": "t2", "tool": "ffuf", "error": "ffuf not installed"}


async def test_unknown_tool_does_nothing(events, fake_client):
    await tasks._run_tool_task("t3", "not-a-tool", "t.test")
    assert events == []


# ── _generate_ai_report_task ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("report_type", "key"),
    [("executive", "executive_summary"), ("technical", "technical_report"), ("risk", "risk_narrative")],
)
async def test_ai_report_task_routes_report_type(monkeypatch, events, report_type, key):
    from sentinel_dast.reporting import ai_narrator

    async def init(self):
        pass

    async def text(self, scan_results):
        return f"{report_type} text"

    monkeypatch.setattr(ai_narrator.AINarrator, "initialize", init)
    for name in ("generate_executive_summary", "generate_technical_report", "generate_risk_narrative"):
        monkeypatch.setattr(ai_narrator.AINarrator, name, text)

    await tasks._generate_ai_report_task("a1", {"results": []}, report_type, "en")

    assert events[-1]["status"] == "complete"
    assert events[-1]["data"] == {key: f"{report_type} text"}


async def test_ai_report_task_reports_errors(monkeypatch, events):
    from sentinel_dast.reporting import ai_narrator

    async def init(self):
        raise RuntimeError("no API key")

    monkeypatch.setattr(ai_narrator.AINarrator, "initialize", init)
    await tasks._generate_ai_report_task("a2", {}, "full", "en")
    assert events[-1] == {"type": "ai_report", "scan_id": "a2", "status": "error", "message": "no API key"}


# ── WebSocket tickets ─────────────────────────────────────────────────


def test_ticket_is_single_use_and_expires():
    ticket, ttl = security.issue_ws_ticket(now=100.0)
    assert ttl == security.WS_TICKET_TTL_SECONDS
    assert len(ticket) >= 40
    assert security.consume_ws_ticket(ticket, now=101.0)
    assert not security.consume_ws_ticket(ticket, now=101.0)

    late, _ = security.issue_ws_ticket(now=200.0)
    assert not security.consume_ws_ticket(late, now=200.0 + ttl + 1)
    assert not security.consume_ws_ticket(None)
    assert not security.consume_ws_ticket("made-up")


def test_outstanding_tickets_are_bounded(monkeypatch):
    monkeypatch.setattr(security, "_ws_tickets", {})
    monkeypatch.setattr(security, "_MAX_OUTSTANDING_TICKETS", 5)
    first, _ = security.issue_ws_ticket(now=1.0)
    for i in range(10):
        security.issue_ws_ticket(now=2.0 + i)
    assert len(security._ws_tickets) == 5
    assert first not in security._ws_tickets


TOKEN = "t" * 32


@pytest.fixture
def remote_mode(monkeypatch):
    monkeypatch.setenv("SENTINEL_WEB_REQUIRE_AUTH", "true")
    monkeypatch.setenv("SENTINEL_WEB_AUTH_TOKEN", TOKEN)
    assert security.is_dashboard_auth_required()


def test_ticket_endpoint_requires_the_token(remote_mode):
    client = TestClient(web.app, base_url="http://127.0.0.1")
    assert client.post("/api/ws/ticket").status_code == 401
    response = client.post("/api/ws/ticket", headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.json()["expires_in"] == 30


def test_websocket_accepts_a_ticket_once(remote_mode):
    client = TestClient(web.app, base_url="http://127.0.0.1")
    ticket = client.post("/api/ws/ticket", headers={"Authorization": f"Bearer {TOKEN}"}).json()["ticket"]

    with client.websocket_connect(f"ws://127.0.0.1:8000/ws?ticket={ticket}") as ws:
        assert ws is not None

    from starlette.websockets import WebSocketDisconnect

    with (
        pytest.raises(WebSocketDisconnect) as excinfo,
        client.websocket_connect(f"ws://127.0.0.1:8000/ws?ticket={ticket}"),
    ):
        pass
    assert excinfo.value.code == 1008


def test_query_token_still_works_but_warns(remote_mode, caplog):
    client = TestClient(web.app, base_url="http://127.0.0.1")
    with caplog.at_level("WARNING"), client.websocket_connect(f"ws://127.0.0.1:8000/ws?token={TOKEN}"):
        pass
    assert "one-time ticket" in caplog.text


# ── Owner-only files ──────────────────────────────────────────────────


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_private_writer_sets_owner_only_modes(tmp_path):
    target = tmp_path / "new-dir" / "scans.json"
    write_private_text(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700

    # Replacing an existing world-readable file tightens it too.
    loose = tmp_path / "loose.bin"
    loose.write_bytes(b"old")
    os.chmod(loose, 0o644)
    write_private_bytes(loose, b"new")
    assert loose.read_bytes() == b"new"
    assert stat.S_IMODE(loose.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_scan_store_file_is_owner_only(tmp_path):
    store = FileScanStore(tmp_path / "scans.json")
    store.save_scan("x", {"scan_id": "x", "url": "https://t.test/"})
    assert stat.S_IMODE((tmp_path / "scans.json").stat().st_mode) == 0o600
    assert json.loads((tmp_path / "scans.json").read_text())["x"]["url"] == "https://t.test/"


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_incident_engagement_and_evidence_files_are_owner_only(tmp_path):
    from sentinel_dast.blueteam.evidence_vault import EvidenceVault
    from sentinel_dast.blueteam.incident_tracker import IncidentTracker
    from sentinel_dast.core.engagements import EngagementStore

    tracker = IncidentTracker(tmp_path / "incidents.json")
    tracker.create(title="t", severity="high", description="d")
    store = EngagementStore(tmp_path / "engagements.json")
    store.create("e", ["t.test"])
    vault = EvidenceVault(tmp_path / "vault")
    vault.store("Authorization: Bearer abc", source="test")

    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
