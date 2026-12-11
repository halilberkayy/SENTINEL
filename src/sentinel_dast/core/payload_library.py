"""
Payload Library v2 — one JSON source for every attack vector the engines send.

Design rules:
  * A payload is data, not code: every vector lives in ``data/payloads/<category>.json``
    so new payloads can ship without touching scanner logic.
  * Every payload declares the oracle that proves it worked. A scanner that finds a
    payload can therefore check *why* it counts as a finding instead of guessing.
  * Validation is strict at test time (``validate()`` returns every defect) and
    forgiving at run time (a broken entry is skipped, the rest of the scan continues).

Schema (v2):
  {
    "schema_version": 2, "category": "sqli", "name": "...", "payloads": [
      {
        "id": "unique_within_category",
        "payload": "vector text, may contain the CANARY token",
        "name": "short label",
        "description": "optional",
        "technique": "union_based | boolean_based | time_based | error_based | ...",
        "dbms": ["mysql", ...],           # sqli only
        "os": ["linux", ...],             # command injection only
        "contexts": ["string_single_quote", ...],
        "severity": "low|medium|high|critical",
        "tags": ["waf-bypass", ...],
        "requires_interaction": true,
        "bypass_techniques": ["..."] ,
        "oracle": {"type": "...", ...}
      }
    ]
  }
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2
CANARY_TOKEN = "CANARY"

# Oracle types the engines know how to evaluate.
ORACLE_TYPES: frozenset[str] = frozenset(
    {
        "regex",  # response must match a regex
        "marker_reflection",  # marker appears only because the server executed the vector
        "reflection",  # vector echoed back in a given context
        "boolean_pair",  # true/false variant differential
        "time_delay",  # response delayed by >= seconds
        "column_count",  # UNION column count probe
        "column_count_via_order_by",
        "oob",  # out-of-band callback expected
        "dom_sink",  # client-side sink analysis
        "manual",  # no automatic proof; report as a probe, not a finding
    }
)

TECHNIQUES: frozenset[str] = frozenset(
    {
        "union_based",
        "boolean_based",
        "time_based",
        "error_based",
        "stacked_queries",
        "second_order",
        "blind",
        "reflected",
        "stored",
        "dom",
        "mutation",
        "separator",
        "substitution",
        "header",
        "path",
        "field_echo",
    }
)

SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical", "info"})

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "payloads"
_REQUIRED_FIELDS = ("id", "payload", "name")
_ID_RE = re.compile(r"^[a-z0-9_]{3,64}$")


class PayloadSchemaError(ValueError):
    """Raised when a payload file cannot be used at all."""


@dataclass(frozen=True)
class PayloadRecord:
    """One attack vector plus the evidence that proves it worked."""

    id: str
    category: str
    payload: str
    name: str
    description: str = ""
    technique: str = ""
    dbms: tuple[str, ...] = ()
    os_names: tuple[str, ...] = ()
    engines: tuple[str, ...] = ()
    contexts: tuple[str, ...] = ()
    content_type: str = ""
    severity: str = "medium"
    tags: tuple[str, ...] = ()
    requires_interaction: bool = False
    bypass_techniques: tuple[str, ...] = ()
    oracle: dict[str, Any] = field(default_factory=dict)
    # Boolean pairs: the sibling variant that must render differently.
    pair_payload: str = ""
    # UI/README metadata: where a human should paste the vector, and how to use it.
    target_parameters: tuple[str, ...] = ()
    usage_guide: str = ""

    # ── Convenience ──────────────────────────────────────────────────
    @property
    def has_oracle(self) -> bool:
        """True when the vector is automatically provable (not a bare probe)."""
        return bool(self.oracle) and self.oracle.get("type") not in (None, "", "manual")

    @property
    def oracle_type(self) -> str:
        return str(self.oracle.get("type", "")) if self.oracle else ""

    def render(self, canary: str | None = None) -> str:
        """Return the vector with the CANARY token substituted (OOB vectors)."""
        if canary and CANARY_TOKEN in self.payload:
            return self.payload.replace(CANARY_TOKEN, canary)
        return self.payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "payload": self.payload,
            "name": self.name,
            "description": self.description,
            "technique": self.technique,
            "dbms": list(self.dbms),
            "os": list(self.os_names),
            "engines": list(self.engines),
            "contexts": list(self.contexts),
            "content_type": self.content_type,
            "severity": self.severity,
            "tags": list(self.tags),
            "requires_interaction": self.requires_interaction,
            "bypass_techniques": list(self.bypass_techniques),
            "oracle": dict(self.oracle),
            "pair_payload": self.pair_payload,
            "target_parameters": list(self.target_parameters),
            "usage_guide": self.usage_guide,
        }


def _as_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


def _parse_record(raw: dict[str, Any], category: str) -> PayloadRecord:
    return PayloadRecord(
        id=str(raw["id"]),
        category=category,
        payload=str(raw["payload"]),
        name=str(raw.get("name") or raw["id"]),
        description=str(raw.get("description") or ""),
        technique=str(raw.get("technique") or ""),
        dbms=_as_tuple(raw.get("dbms")),
        os_names=_as_tuple(raw.get("os")),
        engines=_as_tuple(raw.get("engines")),
        contexts=_as_tuple(raw.get("contexts")),
        content_type=str(raw.get("content_type") or ""),
        severity=str(raw.get("severity") or "medium").lower(),
        tags=_as_tuple(raw.get("tags")),
        requires_interaction=bool(raw.get("requires_interaction", False)),
        bypass_techniques=_as_tuple(raw.get("bypass_techniques")),
        oracle=dict(raw.get("oracle") or {}),
        pair_payload=str(raw.get("pair_payload") or ""),
        target_parameters=_as_tuple(raw.get("target_parameters")),
        usage_guide=str(raw.get("usage_guide") or ""),
    )


def validate_file(path: Path) -> list[str]:
    """Return every schema defect in one payload file (empty list = clean)."""
    errors: list[str] = []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{path.name}: unreadable ({exc})"]

    if not isinstance(raw, dict):
        return [f"{path.name}: top level must be an object"]
    if raw.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"{path.name}: schema_version must be {SCHEMA_VERSION}")
    category = str(raw.get("category") or "")
    if not category or not _ID_RE.match(category):
        errors.append(f"{path.name}: invalid category id {category!r}")
    entries = raw.get("payloads")
    if not isinstance(entries, list) or not entries:
        return [*errors, f"{path.name}: 'payloads' must be a non-empty list"]

    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"{path.name}[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: entry must be an object")
            continue
        for key in _REQUIRED_FIELDS:
            if not entry.get(key):
                errors.append(f"{where}: missing required field '{key}'")
        pid = str(entry.get("id") or "")
        if pid and not _ID_RE.match(pid):
            errors.append(f"{where}: id {pid!r} must be lowercase snake_case")
        if pid in seen:
            errors.append(f"{where}: duplicate id {pid!r}")
        seen.add(pid)

        technique = entry.get("technique")
        if technique and technique not in TECHNIQUES:
            errors.append(f"{where}: unknown technique {technique!r}")
        severity = str(entry.get("severity") or "medium").lower()
        if severity not in SEVERITIES:
            errors.append(f"{where}: unknown severity {severity!r}")

        oracle = entry.get("oracle")
        if oracle is None:
            continue
        if not isinstance(oracle, dict):
            errors.append(f"{where}: oracle must be an object")
            continue
        otype = oracle.get("type")
        if otype not in ORACLE_TYPES:
            errors.append(f"{where}: unknown oracle type {otype!r}")
        if otype == "regex":
            pattern = oracle.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                errors.append(f"{where}: regex oracle needs a 'pattern'")
            else:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"{where}: invalid regex ({exc})")
        elif otype == "time_delay":
            seconds = oracle.get("seconds")
            if not isinstance(seconds, int | float) or seconds <= 0:
                errors.append(f"{where}: time_delay oracle needs positive 'seconds'")
        elif otype == "marker_reflection":
            if not oracle.get("markers"):
                errors.append(f"{where}: marker_reflection oracle needs 'markers'")
        elif otype == "boolean_pair":
            if not entry.get("pair_payload") and oracle.get("expected") is not False:
                if not entry.get("pair_payload") and oracle.get("expected") is True:
                    errors.append(f"{where}: boolean_pair TRUE variant needs 'pair_payload'")
        elif otype == "reflection":
            if not oracle.get("context"):
                errors.append(f"{where}: reflection oracle needs 'context'")

    return errors


class PayloadLibrary:
    """In-memory view over the payload JSON files, filtered and cached."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else DATA_DIR
        self._cache: dict[str, list[PayloadRecord]] = {}

    # ── Loading ──────────────────────────────────────────────────────
    def categories(self) -> list[str]:
        """Every category that has a v2 payload file on disk."""
        found: list[str] = []
        for path in sorted(self.data_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(raw, dict) and raw.get("schema_version") == SCHEMA_VERSION and raw.get("payloads"):
                found.append(str(raw.get("category") or path.stem))
        return found

    def available(self, category: str) -> bool:
        return (self.data_dir / f"{category}.json").is_file()

    def load(self, category: str) -> list[PayloadRecord]:
        """Load (and memoise) every payload for one category."""
        if category in self._cache:
            return self._cache[category]

        path = self.data_dir / f"{category}.json"
        if not path.is_file():
            logger.debug("No payload file for category %s", category)
            self._cache[category] = []
            return []

        defects = validate_file(path)
        if defects:
            logger.warning("Payload file %s has %d schema defects: %s", path.name, len(defects), defects[:3])

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("Cannot read payload file %s: %s", path, exc)
            self._cache[category] = []
            return []

        records: list[PayloadRecord] = []
        for entry in raw.get("payloads", []):
            if not isinstance(entry, dict) or not all(entry.get(k) for k in _REQUIRED_FIELDS):
                continue
            try:
                records.append(_parse_record(entry, category))
            except (TypeError, ValueError) as exc:
                logger.debug("Skipping malformed payload %r: %s", entry.get("id"), exc)

        self._cache[category] = records
        return records

    def all_payloads(self) -> list[PayloadRecord]:
        """Every payload across every category."""
        records: list[PayloadRecord] = []
        for category in self.categories():
            records.extend(self.load(category))
        return records

    # ── Filtering ────────────────────────────────────────────────────
    def query(
        self,
        category: str,
        *,
        technique: str | None = None,
        dbms: str | None = None,
        os_name: str | None = None,
        context: str | None = None,
        contexts: Iterable[str] | None = None,
        tags: Iterable[str] | None = None,
        minimum_severity: str | None = None,
        interactions_allowed: bool = True,
        limit: int | None = None,
    ) -> list[PayloadRecord]:
        """Filter a category by the attributes a scanner knows about the target."""
        want_tags = {t.lower() for t in (tags or ())}
        want_contexts = set(contexts or ())
        if context:
            want_contexts.add(context)
        min_rank = _severity_rank(minimum_severity) if minimum_severity else -1

        result: list[PayloadRecord] = []
        for record in self.load(category):
            if technique and record.technique != technique:
                continue
            if dbms and record.dbms and dbms.lower() not in {d.lower() for d in record.dbms}:
                continue
            if os_name and record.os_names and os_name.lower() not in {o.lower() for o in record.os_names}:
                continue
            if want_contexts and record.contexts and not want_contexts.intersection(record.contexts):
                continue
            if want_tags and not want_tags.intersection(t.lower() for t in record.tags):
                continue
            if min_rank >= 0 and _severity_rank(record.severity) < min_rank:
                continue
            if not interactions_allowed and record.requires_interaction:
                continue
            result.append(record)

        return result[:limit] if limit else result

    def get(self, category: str, payload_id: str) -> PayloadRecord | None:
        for record in self.load(category):
            if record.id == payload_id:
                return record
        return None

    # ── Diagnostics ──────────────────────────────────────────────────
    def validate(self) -> dict[str, list[str]]:
        """Validate every v2 file on disk. Keys with an empty list are clean."""
        result: dict[str, list[str]] = {}
        for path in sorted(self.data_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                result[path.stem] = [f"{path.name}: unreadable"]
                continue
            if isinstance(raw, dict) and raw.get("schema_version") == SCHEMA_VERSION:
                result[path.stem] = validate_file(path)
        return result

    def stats(self) -> dict[str, Any]:
        """Counts per category, useful for the CLI/UI and for regression tests."""
        per_category = {category: len(self.load(category)) for category in self.categories()}
        all_records = self.all_payloads()
        return {
            "categories": per_category,
            "total": len(all_records),
            "provable": sum(1 for r in all_records if r.has_oracle),
            "oob": sum(1 for r in all_records if r.oracle_type == "oob"),
            "waf_bypass": sum(1 for r in all_records if "waf-bypass" in r.tags),
            "uses_canary": sum(1 for r in all_records if CANARY_TOKEN in r.payload),
        }


def _severity_rank(value: str | None) -> int:
    return {"low": 1, "medium": 2, "high": 3, "critical": 4, "info": 0}.get(str(value or "").lower(), 0)


@lru_cache(maxsize=1)
def get_payload_library() -> PayloadLibrary:
    """Process-wide library instance (files are read once)."""
    return PayloadLibrary()


def payloads_for(
    category: str,
    *,
    technique: str | None = None,
    dbms: str | None = None,
    os_name: str | None = None,
    context: str | None = None,
    contexts: Iterable[str] | None = None,
    tags: Iterable[str] | None = None,
    minimum_severity: str | None = None,
    interactions_allowed: bool = True,
    limit: int | None = None,
) -> list[PayloadRecord]:
    """Module-level shortcut used by the scanner engines."""
    return get_payload_library().query(
        category,
        technique=technique,
        dbms=dbms,
        os_name=os_name,
        context=context,
        contexts=contexts,
        tags=tags,
        minimum_severity=minimum_severity,
        interactions_allowed=interactions_allowed,
        limit=limit,
    )
