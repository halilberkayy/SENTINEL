"""
Tamper-Evident Content-Addressed Evidence Vault for SENTINEL Blue/Red Operations.

Stores scan & incident evidence with:
  - SHA-256 content addressing and cryptographic integrity verification
  - Automatic secret redaction for safe report sharing (Bearer tokens, AWS keys, private keys, passwords)
  - Optional Fernet symmetric encryption at rest (via SENTINEL_VAULT_KEY)
  - Persistent JSON manifest (`output/evidence_vault/manifest.json`)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:password|passwd|api_key|secret_key|token)\s*[:=]\s*['\"]?)([^\s'\",;}{]+)"), r"\1[REDACTED]"),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact common credentials/tokens from evidence text. Returns (redacted_text, count)."""
    redacted = text
    total = 0
    for pattern, repl in _REDACTION_PATTERNS:
        redacted, n = pattern.subn(repl, redacted)
        total += n
    return redacted, total


@dataclass
class EvidenceRecord:
    """Metadata record for a single stored evidence artifact."""

    id: str
    source: str
    kind: str
    sha256: str
    original_path: str
    redacted_path: str
    redacted_count: int
    encrypted: bool
    scan_id: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "kind": self.kind,
            "sha256": self.sha256,
            "original_path": self.original_path,
            "redacted_path": self.redacted_path,
            "redacted_count": self.redacted_count,
            "encrypted": self.encrypted,
            "scan_id": self.scan_id,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }


class EvidenceVault:
    """Local tamper-evident SHA-256 evidence vault."""

    def __init__(self, vault_dir: str | Path | None = None, fernet_key: str | None = None) -> None:
        base = vault_dir or os.getenv("SENTINEL_EVIDENCE_DIR") or "output/evidence_vault"
        self.vault_dir = Path(base).resolve()
        self.originals_dir = self.vault_dir / "originals"
        self.redacted_dir = self.vault_dir / "redacted"
        self.manifest_path = self.vault_dir / "manifest.json"
        self.originals_dir.mkdir(parents=True, exist_ok=True)
        self.redacted_dir.mkdir(parents=True, exist_ok=True)

        key = fernet_key or os.getenv("SENTINEL_VAULT_KEY", "").strip()
        self._fernet = Fernet(key.encode("utf-8")) if key else None
        self._records: dict[str, EvidenceRecord] = {}
        self._load_manifest()

    def _load_manifest(self) -> None:
        if not self.manifest_path.is_file():
            return
        try:
            raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("id"):
                        self._records[item["id"]] = EvidenceRecord(**item)
        except (OSError, json.JSONDecodeError, TypeError) as exc:
            logger.warning("Failed to load evidence manifest %s: %s", self.manifest_path, exc)

    def _save_manifest(self) -> None:
        payload = [r.to_dict() for r in self._records.values()]
        tmp = self.manifest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.manifest_path)

    def store(
        self,
        content: str,
        source: str,
        kind: str = "scan_output",
        scan_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> EvidenceRecord:
        """Store evidence artifact, compute SHA-256, and generate redacted copy."""
        raw_bytes = content.encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()

        orig_path = self.originals_dir / f"{digest}.bin"
        if not orig_path.exists():
            stored = self._fernet.encrypt(raw_bytes) if self._fernet else raw_bytes
            orig_path.write_bytes(stored)

        redacted_text, redactions = redact_secrets(content)
        red_path = self.redacted_dir / f"{digest}.redacted.txt"
        if not red_path.exists():
            red_path.write_text(redacted_text, encoding="utf-8")

        rec = EvidenceRecord(
            id=f"ev-{uuid.uuid4().hex[:12]}",
            source=source,
            kind=kind,
            sha256=digest,
            original_path=str(orig_path),
            redacted_path=str(red_path),
            redacted_count=redactions,
            encrypted=self._fernet is not None,
            scan_id=scan_id,
            metadata=metadata or {},
        )
        self._records[rec.id] = rec
        self._save_manifest()
        return rec

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        return self._records.get(evidence_id)

    def list_all(self, scan_id: str | None = None) -> list[EvidenceRecord]:
        items = list(self._records.values())
        if scan_id:
            items = [i for i in items if i.scan_id == scan_id]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items

    def read_redacted(self, evidence_id: str) -> str | None:
        rec = self._records.get(evidence_id)
        if not rec:
            return None
        path = Path(rec.redacted_path)
        return path.read_text(encoding="utf-8") if path.is_file() else None

    def verify_integrity(self, evidence_id: str) -> dict[str, Any]:
        """Recompute SHA-256 of the stored artifact and compare against manifest digest."""
        rec = self._records.get(evidence_id)
        if not rec:
            return {"valid": False, "reason": "Evidence record not found"}
        orig_path = Path(rec.original_path)
        if not orig_path.is_file():
            return {"valid": False, "reason": "Original artifact file missing"}
        try:
            raw = orig_path.read_bytes()
            if rec.encrypted:
                if not self._fernet:
                    return {"valid": False, "reason": "Vault encryption key not configured"}
                raw = self._fernet.decrypt(raw)
            actual = hashlib.sha256(raw).hexdigest()
            matched = actual == rec.sha256
            return {
                "valid": matched,
                "evidence_id": rec.id,
                "expected_sha256": rec.sha256,
                "actual_sha256": actual,
                "reason": "Integrity verified" if matched else "SHA-256 mismatch — artifact modified!",
            }
        except Exception as exc:
            return {"valid": False, "evidence_id": rec.id, "reason": f"Verification error: {exc}"}
