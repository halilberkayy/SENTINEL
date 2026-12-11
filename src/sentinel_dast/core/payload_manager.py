"""
Payload reference manager — the read-only view the CLI, API and UI use.

The vectors themselves live in ``data/payloads/*.json`` and are loaded through
``payload_library``. This module only shapes them for humans: category aliases for
the old names (RCE, LFI), a "where should I paste this" guide, and a suggestion
matcher for a URL with query parameters.

Nothing here executes a request; it describes what a human could send.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .injection import classify_hint
from .payload_library import PayloadRecord, get_payload_library

logger = logging.getLogger(__name__)

# Old library categories (still sent by the UI/API) -> current payload files.
CATEGORY_ALIASES: dict[str, tuple[str, ...]] = {
    "xss": ("xss",),
    "sqli": ("sqli",),
    "ssrf": ("ssrf",),
    "lfi": ("lfi",),
    "xxe": ("xxe",),
    "ssti": ("ssti",),
    "rce": ("command_injection", "ssti"),
    "command_injection": ("command_injection",),
    "cmdi": ("command_injection",),
}

# Where a vector belongs, when the payload file does not say.
DEFAULT_TARGETS: dict[str, tuple[str, ...]] = {
    "sqli": ("id", "user_id", "order", "filter", "page"),
    "xss": ("q", "search", "name", "comment", "redirect"),
    "ssrf": ("url", "image", "webhook", "callback", "dest"),
    "lfi": ("file", "path", "page", "template", "download"),
    "xxe": ("xml", "body", "import", "soap"),
    "ssti": ("name", "template", "message", "subject"),
    "command_injection": ("cmd", "exec", "host", "ip", "target"),
}

# How to use a vector, keyed by oracle type.
ORACLE_GUIDES: dict[str, str] = {
    "regex": "Send it and look for the regex match in the response body. Compare with a clean request first.",
    "marker_reflection": "Send it; the marker must appear in the body and must be absent from a clean request.",
    "reflection": "Send it and inspect where the reflection landed (HTML, attribute, script, URL).",
    "boolean_pair": "Send this vector and its pair. The page must render differently between the two.",
    "time_delay": "Send it and time the response. Confirm with a control request that has the same syntax but no delay.",
    "column_count": "Increase the NULL count until the column-mismatch error disappears, then place a marker in that column.",
    "oob": "Replace CANARY with your listener host (or start a listener) and watch for the callback.",
    "dom_sink": "Paste into the fragment and watch the browser network/DOM tab.",
    "manual": "No automatic oracle: compare the response against a clean request by hand.",
}


def category_files(category: str | None) -> tuple[str, ...]:
    if not category or category.lower() == "all":
        return tuple(get_payload_library().categories())
    lowered = category.lower().strip()
    return CATEGORY_ALIASES.get(lowered, (lowered,))


class PayloadManager:
    """Read-only payload reference built on the JSON library."""

    def __init__(self, library=None):
        self.library = library or get_payload_library()

    # ── Listing ──────────────────────────────────────────────────────
    @property
    def payloads(self) -> list[dict[str, Any]]:
        """Every payload, flattened for the reference table."""
        return [self._to_row(record) for record in self._records()]

    def _records(self, category: str | None = None) -> list[PayloadRecord]:
        records: list[PayloadRecord] = []
        for file_name in category_files(category):
            records.extend(self.library.load(file_name))
        return records

    def get_payloads_by_category(self, category: str) -> list[dict[str, Any]]:
        """All vectors for a category (legacy names accepted)."""
        return [self._to_row(record) for record in self._records(category)]

    def get_payloads_by_tag(self, tag: str) -> list[dict[str, Any]]:
        wanted = tag.lower()
        return [self._to_row(r) for r in self._records() if wanted in r.tags]

    def search(self, term: str) -> list[dict[str, Any]]:
        needle = term.lower().strip()
        if not needle:
            return self.payloads
        return [
            self._to_row(record)
            for record in self._records()
            if needle in record.payload.lower()
            or needle in record.name.lower()
            or needle in record.id
            or any(needle in tag for tag in record.tags)
        ]

    # ── Guides ───────────────────────────────────────────────────────
    def get_attack_guide(self, payload_id: str) -> dict[str, str] | None:
        """Human readout for one vector, or None when the id is unknown."""
        for record in self._records():
            if record.id != payload_id:
                continue
            guide = record.usage_guide or ORACLE_GUIDES.get(record.oracle_type, "")
            return {
                "Title": record.name,
                "Risk": record.severity,
                "Payload": record.payload,
                "Target Params": ", ".join(record.target_parameters or DEFAULT_TARGETS.get(record.category, ()))
                or "(any input)",
                "Execution Guide": guide or "No specific guide: compare against a clean request.",
                "Evasion Tips": ", ".join(record.bypass_techniques) or "none recorded",
                "Oracle": record.oracle_type or "manual",
                "Pair": record.pair_payload or "",
                "Category": record.category,
                "Tags": ", ".join(record.tags),
            }
        return None

    def suggest_payloads_for_url(self, url: str, limit: int = 40) -> list[dict[str, Any]]:
        """Match vectors to the parameter names in a URL by sink type."""
        params = [name for name, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
        if not params:
            return []
        hints = {classify_hint(name) for name in params}
        hint_to_category = {
            "sql": "sqli",
            "html": "xss",
            "url": "ssrf",
            "file": "lfi",
            "template": "ssti",
            "command": "command_injection",
            "xml": "xxe",
        }
        suggestions: list[dict[str, Any]] = []
        for hint in hints:
            category = hint_to_category.get(hint)
            if not category:
                continue
            suggestions.extend(self.get_payloads_by_category(category))
        return suggestions[:limit]

    # ── Shaping ──────────────────────────────────────────────────────
    def _to_row(self, record: PayloadRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "name": record.name,
            "category": record.category,
            "risk": record.severity,
            "payload": record.payload,
            "description": record.description,
            "target_parameters": list(record.target_parameters or DEFAULT_TARGETS.get(record.category, ())),
            "evasion_techniques": list(record.bypass_techniques),
            "technique": record.technique,
            "tags": list(record.tags),
            "oracle": record.oracle_type,
            "pair_payload": record.pair_payload,
            "usage_guide": record.usage_guide,
        }

    def stats(self) -> dict[str, Any]:
        return self.library.stats()


def category_choices() -> list[str]:
    """Category ids the UI can offer, legacy and current."""
    files = set(get_payload_library().categories())
    legacy = {name for name, targets in CATEGORY_ALIASES.items() if files.intersection(targets)}
    return sorted(files | legacy)


_LABELS = {
    "sqli": "SQLi",
    "xss": "XSS",
    "ssrf": "SSRF",
    "lfi": "LFI",
    "xxe": "XXE",
    "ssti": "SSTI",
    "rce": "RCE",
    "command_injection": "Command Injection",
}


def category_label(category: str) -> str:
    return _LABELS.get(category.lower(), category.upper())


def is_known_category(category: str) -> bool:
    return bool(re.fullmatch(r"[a-z_]{2,32}", category.lower())) and category.lower() in CATEGORY_ALIASES


__all__ = [
    "CATEGORY_ALIASES",
    "PayloadManager",
    "category_choices",
    "category_files",
    "category_label",
    "is_known_category",
]
