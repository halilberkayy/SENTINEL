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


# ── External anchor ────────────────────────────────────────────────────
from sentinel_dast.core.sqlite_store import GENESIS_HASH, _row_hash  # noqa: E402


@pytest.fixture
def anchored(tmp_path, monkeypatch):
    anchor = tmp_path / "elsewhere" / "audit.anchor"
    anchor.parent.mkdir()
    monkeypatch.setenv("SENTINEL_AUDIT_ANCHOR", str(anchor))
    db = SQLiteScanStore(tmp_path / "data" / "sentinel.db")
    yield db, anchor
    db.close()


def _rebuild_chain(path, drop_seq):
    """What an attacker with write access to the database can do: delete a row
    and recompute every hash so the chain verifies again."""
    con = sqlite3.connect(path)
    con.execute("DELETE FROM audit_log WHERE seq = ?", (drop_seq,))
    prev = GENESIS_HASH
    for seq, at, actor, action, subject, detail in con.execute(
        "SELECT seq, at, actor, action, subject, detail FROM audit_log ORDER BY seq"
    ).fetchall():
        digest = _row_hash(prev, at, actor, action, subject, detail)
        con.execute("UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?", (prev, digest, seq))
        prev = digest
    con.commit()
    con.close()


def test_every_committed_row_is_anchored(anchored):
    store, anchor = anchored
    store.save_scan("a", {"target": "https://a.example"})
    store.record_audit("scan.started", "b")
    store.delete_scan("a")
    lines = [json.loads(line) for line in anchor.read_text().splitlines()]
    assert [line["seq"] for line in lines] == [1, 2, 3]
    assert lines[-1]["hash"] == store.get_audit_log(1)[0]["hash"]
    assert stat.S_IMODE(os.stat(anchor).st_mode) == 0o600 or sys.platform == "win32"
    report = store.verify_audit_chain()
    assert report["ok"] and report["anchor"] == {
        "path": str(anchor),
        "ok": True,
        "checked": 3,
        "mismatch_at": None,
        "unanchored_at": None,
        "unreadable_lines": 0,
    }


def test_a_rebuilt_chain_passes_alone_but_not_against_the_anchor(anchored, tmp_path):
    store, _ = anchored
    for name in ("a", "b", "c"):
        store.save_scan(name, {"target": f"https://{name}.example"})
    store.delete_scan("b")  # the row someone wants gone is seq 4
    store.save_scan("d", {"target": "https://d.example"})
    _rebuild_chain(store.path, drop_seq=4)

    report = store.verify_audit_chain()
    assert report["broken_at"] is None, "the rebuilt chain is internally consistent"
    assert not report["ok"] and report["anchor"]["mismatch_at"] == 4


def test_a_truncated_log_is_caught_by_the_anchor(anchored):
    store, _ = anchored
    for name in ("a", "b", "c"):
        store.save_scan(name, {"target": f"https://{name}.example"})
    con = sqlite3.connect(store.path)
    con.execute("DELETE FROM audit_log WHERE seq = 3")
    con.commit()
    con.close()
    report = store.verify_audit_chain()
    assert report["broken_at"] is None and report["anchor"]["mismatch_at"] == 3 and not report["ok"]


def test_a_removed_anchor_file_is_reported(anchored):
    store, anchor = anchored
    store.save_scan("a", {"target": "https://a.example"})
    anchor.unlink()
    report = store.verify_audit_chain()
    assert not report["ok"] and report["anchor"]["missing"]


def test_an_unwritable_anchor_never_loses_the_row(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AUDIT_ANCHOR", str(tmp_path / "no-such-dir" / "audit.anchor"))
    store = SQLiteScanStore(tmp_path / "data" / "sentinel.db")
    store.save_scan("a", {"target": "https://a.example"})
    assert store.get_scan("a") is not None and store.get_audit_log(1)[0]["action"]
    assert not store.verify_audit_chain()["ok"]
    store.close()


def test_no_anchor_configured_keeps_the_old_report(store):
    store.save_scan("a", {"target": "https://a.example"})
    assert store.verify_audit_chain() == {"ok": True, "rows": 1, "broken_at": None}


def test_an_emptied_or_garbled_anchor_fails_closed(anchored):
    store, anchor = anchored
    store.save_scan("a", {"target": "https://a.example"})
    anchor.write_text("")
    assert not store.verify_audit_chain()["ok"], "an empty anchor is no evidence"
    anchor.write_text('{"seq": 1, "hash": "x"\n')
    assert not store.verify_audit_chain()["ok"]


def test_a_missed_anchor_is_caught_up_and_a_gap_is_reported(anchored, monkeypatch):
    store, anchor = anchored
    store.save_scan("a", {"target": "https://a.example"})  # seq 1, anchored
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if str(path) == str(anchor):
            raise OSError("disk full")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", failing_open)
    store.save_scan("b", {"target": "https://b.example"})  # seq 2, anchor write fails
    report = store.verify_audit_chain()
    assert not report["ok"] and report["anchor"]["unanchored_at"] == 2

    monkeypatch.setattr(os, "open", real_open)
    store.save_scan("c", {"target": "https://c.example"})  # seq 3 also writes the missed seq 2
    assert [json.loads(line)["seq"] for line in anchor.read_text().splitlines()] == [1, 2, 3]
    assert store.verify_audit_chain()["ok"]


def test_anchoring_can_start_on_an_existing_database(tmp_path, monkeypatch):
    db = tmp_path / "data" / "sentinel.db"
    plain = SQLiteScanStore(db)
    plain.save_scan("old", {"target": "https://old.example"})
    plain.close()
    monkeypatch.setenv("SENTINEL_AUDIT_ANCHOR", str(tmp_path / "audit.anchor"))
    store = SQLiteScanStore(db)
    store.save_scan("new", {"target": "https://new.example"})
    report = store.verify_audit_chain()
    assert report["ok"] and report["anchor"]["checked"] == 1
    store.close()
