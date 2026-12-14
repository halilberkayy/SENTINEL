"""SQLite scan store and its hash-chained audit log."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys

import pytest

from sentinel_dast.core.sqlite_store import SQLiteScanStore


@pytest.fixture
def store(tmp_path):
    db = SQLiteScanStore(tmp_path / "data" / "sentinel.db")
    yield db
    db.close()


def test_same_interface_as_file_store(store):
    store.save_scan("a", {"target": "https://a.example", "status": "completed"})
    store.save_scan("b", {"target": "https://b.example", "status": "completed"})
    assert store.get_scan("a")["target"] == "https://a.example" and "saved_at" in store.get_scan("a")
    assert [s["target"] for s in store.get_recent_scans(1)] == ["https://b.example"]
    assert store.delete_scan("a") and not store.delete_scan("a")
    assert store.get_scan("a") is None
    store.clear()
    assert store.get_recent_scans() == []


def test_every_mutation_is_audited_with_actor(store):
    store.save_scan("a", {"target": "https://a.example", "status": "running"})
    store.save_scan("a", {"target": "https://a.example", "status": "completed"})
    store.delete_scan("a", actor="dashboard@10.0.0.5")
    store.record_audit("license.loaded", "LIC-1", {"tier": "offensive"}, actor="cli")
    log = store.get_audit_log()
    assert [e["action"] for e in log] == ["license.loaded", "scan.deleted", "scan.updated", "scan.saved"]
    assert log[1]["actor"] == "dashboard@10.0.0.5"
    assert log[2]["detail"] == {"status": "completed", "target": "https://a.example"}
    assert store.verify_audit_chain() == {"ok": True, "rows": 4, "broken_at": None}


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit_log SET actor = 'someone-else' WHERE seq = 2",
        "DELETE FROM audit_log WHERE seq = 2",
    ],
)
def test_editing_or_deleting_a_past_row_breaks_the_chain(tmp_path, tamper):
    path = tmp_path / "s.db"
    db = SQLiteScanStore(path)
    for scan_id in "abc":
        db.save_scan(scan_id, {"target": scan_id})
    db.close()

    raw = sqlite3.connect(path)
    raw.execute(tamper)
    raw.commit()
    raw.close()

    reopened = SQLiteScanStore(path)
    result = reopened.verify_audit_chain()
    reopened.close()
    assert result["ok"] is False and result["broken_at"] in (2, 3)


def test_legacy_json_is_imported_once(tmp_path):
    (tmp_path / "scans.json").write_text(
        json.dumps({"old": {"target": "https://old.example", "saved_at": "2026-01-01"}})
    )
    db = SQLiteScanStore(tmp_path / "sentinel.db")
    assert db.get_scan("old")["target"] == "https://old.example"
    assert db.get_audit_log()[0]["action"] == "store.imported"
    db.delete_scan("old")
    db.close()

    again = SQLiteScanStore(tmp_path / "sentinel.db")
    assert again.get_scan("old") is None, "an emptied store must not re-import"
    again.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_database_is_owner_only(store):
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path.parent).st_mode) == 0o700


def test_env_selects_sqlite_and_audit_endpoint(tmp_path, monkeypatch):
    import importlib

    from sentinel_dast.core import scan_repository

    monkeypatch.setenv("SENTINEL_SCAN_STORE", "sqlite")
    store = scan_repository.get_persistent_scan_store(tmp_path / "x.db")
    assert isinstance(store, SQLiteScanStore)
    store.save_scan("s1", {"target": "https://a.example"})

    from fastapi.testclient import TestClient

    web_app = importlib.import_module("sentinel_dast.web.app")
    from sentinel_dast.web.state import scan_manager

    monkeypatch.setattr(scan_manager, "store", store)
    client = TestClient(web_app.app, base_url="http://127.0.0.1")
    assert client.delete("/api/scans/s1").status_code == 200
    body = client.get("/api/audit").json()
    assert body["chain"]["ok"] is True
    assert body["entries"][0]["action"] == "scan.deleted" and body["entries"][0]["actor"].startswith("dashboard@")
    store.close()
