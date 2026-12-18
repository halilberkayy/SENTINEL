"""SQLite scan store with a hash-chained audit log.

Drop-in for ``FileScanStore`` (same methods), chosen with
``SENTINEL_SCAN_STORE=sqlite``. Each save writes one row instead of rewriting
the whole history, and every change to stored scans is recorded in an
append-only audit log:

    seq | at | actor | action | subject | detail | prev_hash | hash

``hash`` is SHA-256 over the previous row's hash and this row's fields, so
editing or deleting a past row breaks the chain and ``verify_audit_chain``
reports the first broken sequence number. The chain shows tampering; it does
not prevent it: anyone who can write the file can rebuild the whole chain.

``SENTINEL_AUDIT_ANCHOR`` closes that gap. When set, every committed row also
appends ``{"seq", "hash", "at"}`` to that file, and ``verify_audit_chain``
checks each anchored hash against the database. A rebuilt chain changes the
hashes, so it no longer matches the anchors, and a cut-off chain is missing
anchored rows. The anchor only helps if it lives where the database's writer
cannot rewrite it: another host's mount, a file with ``chattr +a``, or a path a
log shipper forwards to a SIEM or to object storage with retention lock.

The database file is created 0600 in a directory created 0700. A legacy
``scans.json`` next to it is imported once, into a database with no history yet.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_dast.utils.private_files import PRIVATE_FILE_MODE, ensure_private_dir

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id  TEXT PRIMARY KEY,
    saved_at TEXT NOT NULL,
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_saved_at ON scans (saved_at);
CREATE TABLE IF NOT EXISTS audit_log (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    at        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    subject   TEXT NOT NULL,
    detail    TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
"""


def _row_hash(prev_hash: str, at: str, actor: str, action: str, subject: str, detail: str) -> str:
    material = json.dumps([prev_hash, at, actor, action, subject, detail], separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


ANCHOR_ENV = "SENTINEL_AUDIT_ANCHOR"


def _read_anchors(path: Path) -> tuple[list[tuple[int, str]], int]:
    """Anchored (seq, hash) pairs and the count of lines that did not parse."""
    anchors: list[tuple[int, str]] = []
    unreadable = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            anchors.append((int(entry["seq"]), str(entry["hash"])))
        except (ValueError, KeyError, TypeError):
            unreadable += 1
    return anchors, unreadable


class SQLiteScanStore:
    """Scan history in SQLite, with every mutation in a tamper-evident audit log."""

    def __init__(self, path: str | Path | None = None, legacy_json: str | Path | None = None) -> None:
        override = os.getenv("SENTINEL_SCANS_DB")
        self.path = Path(path) if path else Path(override or "output/sentinel.db")
        ensure_private_dir(self.path.parent)
        if not self.path.exists():
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, PRIVATE_FILE_MODE))
        anchor = os.getenv(ANCHOR_ENV, "").strip()
        self._anchor: Path | None = Path(anchor) if anchor else None
        self._anchored_seq: int | None = None
        if self._anchor is not None and self._anchor.is_file():
            try:
                existing, _ = _read_anchors(self._anchor)
                self._anchored_seq = max((seq for seq, _ in existing), default=None)
            except OSError:
                self._anchored_seq = None
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.executescript(_SCHEMA)
        self._import_legacy(Path(legacy_json) if legacy_json else self.path.with_name("scans.json"))

    # ── Scan store interface (same as InMemoryScanStore / FileScanStore) ──
    def save_scan(self, scan_id: str, data: dict[str, Any], actor: str = "system") -> None:
        saved_at = datetime.now(timezone.utc).isoformat()
        record = {**data, "saved_at": saved_at}
        with self._lock:
            existed = self._db.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)).fetchone() is not None
            self._db.execute("BEGIN")
            try:
                self._db.execute(
                    "INSERT INTO scans (scan_id, saved_at, data) VALUES (?, ?, ?) "
                    "ON CONFLICT(scan_id) DO UPDATE SET saved_at = excluded.saved_at, data = excluded.data",
                    (scan_id, saved_at, json.dumps(record, default=str)),
                )
                self._append_audit(
                    actor,
                    "scan.updated" if existed else "scan.saved",
                    scan_id,
                    {"target": data.get("target") or data.get("url"), "status": data.get("status")},
                )
                self._db.execute("COMMIT")
                self._write_anchor()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT data FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def get_recent_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT data FROM scans ORDER BY saved_at DESC LIMIT ?", (max(0, int(limit)),)
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def delete_scan(self, scan_id: str, actor: str = "system") -> bool:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                deleted = self._db.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,)).rowcount > 0
                if deleted:
                    self._append_audit(actor, "scan.deleted", scan_id, {})
                self._db.execute("COMMIT")
                self._write_anchor()
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return deleted

    def clear(self, actor: str = "system") -> None:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                count = self._db.execute("DELETE FROM scans").rowcount
                self._append_audit(actor, "scan.cleared", "*", {"deleted": count})
                self._db.execute("COMMIT")
                self._write_anchor()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    # ── Audit log ──────────────────────────────────────────────────────
    def record_audit(
        self, action: str, subject: str, detail: dict[str, Any] | None = None, actor: str = "system"
    ) -> None:
        """Record an event that is not a store mutation (e.g. a scan started, a license loaded)."""
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._append_audit(actor, action, subject, detail or {})
                self._db.execute("COMMIT")
                self._write_anchor()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def get_audit_log(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, at, actor, action, subject, detail, hash FROM audit_log ORDER BY seq DESC LIMIT ?",
                (max(0, int(limit)),),
            ).fetchall()
        return [
            {
                "seq": r[0],
                "at": r[1],
                "actor": r[2],
                "action": r[3],
                "subject": r[4],
                "detail": json.loads(r[5]),
                "hash": r[6],
            }
            for r in rows
        ]

    def verify_audit_chain(self) -> dict[str, Any]:
        """Recompute the chain, then compare it with the external anchor if one is set.

        ``ok`` False names the first row whose hash or link does not match
        (``broken_at``) or, with an anchor, the first anchored row that the
        database no longer holds with the same hash (``anchor.mismatch_at``).
        """
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, at, actor, action, subject, detail, prev_hash, hash FROM audit_log ORDER BY seq"
            ).fetchall()
        result: dict[str, Any] = {"ok": True, "rows": len(rows), "broken_at": None}
        expected_prev = GENESIS_HASH
        for seq, at, actor, action, subject, detail, prev_hash, stored in rows:
            if prev_hash != expected_prev or _row_hash(prev_hash, at, actor, action, subject, detail) != stored:
                result.update(ok=False, broken_at=seq)
                break
            expected_prev = stored
        if self._anchor is not None:
            result["anchor"] = self._check_anchor({seq: stored for seq, *_, stored in rows})
            result["ok"] = result["ok"] and result["anchor"]["ok"]
        return result

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ── Internals ──────────────────────────────────────────────────────
    def _check_anchor(self, held: dict[int, str]) -> dict[str, Any]:
        """Every anchor must match the database, and every row from the first
        anchored one on must be anchored. Anything else fails closed."""
        assert self._anchor is not None
        report: dict[str, Any] = {
            "path": str(self._anchor),
            "ok": True,
            "checked": 0,
            "mismatch_at": None,
            "unanchored_at": None,
        }
        if not self._anchor.is_file():
            # Rows exist but nothing was ever anchored: the anchor was removed or never written.
            report.update(ok=not held, missing=True)
            return report
        try:
            anchors, unreadable = _read_anchors(self._anchor)
        except OSError as exc:
            report.update(ok=False, error=type(exc).__name__)
            return report
        report["checked"] = len(anchors)
        report["unreadable_lines"] = unreadable
        if unreadable:
            report["ok"] = False  # a line that does not parse is not evidence of anything
        if not anchors:
            report.update(ok=report["ok"] and not held, missing=bool(held))
            return report
        anchored = dict(anchors)
        for seq in sorted(anchored):
            if held.get(seq) != anchored[seq]:
                report.update(ok=False, mismatch_at=seq)
                break
        # Anchoring may start on a database that already had rows; from the first
        # anchored row on, a row without an anchor is one the file never saw.
        first = min(anchored)
        missing = [seq for seq in sorted(held) if seq >= first and seq not in anchored]
        if missing:
            report.update(ok=False, unanchored_at=missing[0])
        return report

    def _write_anchor(self) -> None:
        """Append every row not yet anchored (the head row on first use).

        Called after COMMIT with the lock held. A failed or short write is
        logged and caught up on the next commit; until then verify reports
        the gap.
        """
        if self._anchor is None:
            return
        try:
            if self._anchored_seq is None:
                rows = self._db.execute("SELECT seq, hash, at FROM audit_log ORDER BY seq DESC LIMIT 1").fetchall()
            else:
                rows = self._db.execute(
                    "SELECT seq, hash, at FROM audit_log WHERE seq > ? ORDER BY seq", (self._anchored_seq,)
                ).fetchall()
            if not rows:
                return
            data = "".join(
                json.dumps({"seq": seq, "hash": digest, "at": at}, separators=(",", ":")) + "\n"
                for seq, digest, at in rows
            ).encode("utf-8")
            fd = os.open(self._anchor, os.O_WRONLY | os.O_APPEND | os.O_CREAT, PRIVATE_FILE_MODE)
            try:
                written = os.write(fd, data)
            finally:
                os.close(fd)
            if written != len(data):
                raise OSError(f"short write ({written} of {len(data)} bytes)")
            self._anchored_seq = rows[-1][0]
        except Exception:  # noqa: BLE001 - never undo a committed row over its anchor
            logger.exception("could not write the audit anchor to %s", self._anchor)

    def _append_audit(self, actor: str, action: str, subject: str, detail: dict[str, Any]) -> None:
        """Caller holds the lock and an open transaction."""
        row = self._db.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else GENESIS_HASH
        at = datetime.now(timezone.utc).isoformat()
        detail_text = json.dumps(detail, sort_keys=True, default=str)
        self._db.execute(
            "INSERT INTO audit_log (at, actor, action, subject, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                at,
                actor,
                action,
                subject,
                detail_text,
                prev_hash,
                _row_hash(prev_hash, at, actor, action, subject, detail_text),
            ),
        )

    def _import_legacy(self, legacy: Path) -> None:
        if not legacy.is_file():
            return
        with self._lock:
            # Only into a brand-new database: once the store has any history, an
            # emptied table must stay empty instead of resurrecting deleted scans.
            if self._db.execute("SELECT 1 FROM audit_log LIMIT 1").fetchone():
                return
            try:
                raw = json.loads(legacy.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Could not import legacy scan history %s: %s", legacy, exc)
                return
            if not isinstance(raw, dict):
                return
            self._db.execute("BEGIN")
            for scan_id, data in raw.items():
                if isinstance(data, dict):
                    saved_at = str(data.get("saved_at") or datetime.now(timezone.utc).isoformat())
                    self._db.execute(
                        "INSERT OR IGNORE INTO scans (scan_id, saved_at, data) VALUES (?, ?, ?)",
                        (str(scan_id), saved_at, json.dumps(data, default=str)),
                    )
            self._append_audit("system", "store.imported", str(legacy), {"scans": len(raw)})
            self._db.execute("COMMIT")
            self._write_anchor()
        logger.info("Imported %d scan(s) from %s into %s", len(raw), legacy, self.path)
