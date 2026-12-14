"""Bug bounty report drafts (HackerOne / Bugcrowd) and a per-program duplicate ledger.

A draft follows the fields the platform's submission form asks for: asset,
weakness (CWE), severity with a CVSS 3.1 vector, steps to reproduce, a curl
proof of concept and impact. Credentials in the curl command (Authorization,
Cookie) are masked: a report is shared with the program's triage team.

The ledger remembers, per program, every finding a draft was written for and
what happened to it (drafted, submitted, duplicate, accepted, informative,
not-applicable, resolved), keyed by the same fingerprint scan diffs use. A
finding already in the ledger does not get a second draft, which is how you
avoid reporting your own duplicate months later.

Drafts are a starting point. Reproduce the issue by hand, check the program's
rules and rewrite the impact for the actual application before submitting.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_dast.core.cvss import get_cvss_for_vulnerability
from sentinel_dast.core.scan_diff import _fingerprint
from sentinel_dast.utils.private_files import ensure_private_dir, write_private_text

LEDGER_DIR = Path("output/bounty")
STATUSES = ("drafted", "submitted", "duplicate", "accepted", "informative", "not-applicable", "resolved")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Bugcrowd Vulnerability Rating Taxonomy categories for the classes SENTINEL
# reports most often. A suggestion only: pick the exact VRT entry on submission.
_VRT = {
    "xss": "Cross-Site Scripting (XSS)",
    "sqli": "Server-Side Injection > SQL Injection",
    "sql": "Server-Side Injection > SQL Injection",
    "ssti": "Server-Side Injection > Server-Side Template Injection (SSTI)",
    "ssrf": "Server Security Misconfiguration > Server-Side Request Forgery (SSRF)",
    "redirect": "Unvalidated Redirects and Forwards > Open Redirect",
    "idor": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
    "bola": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
    "cors": "Server Security Misconfiguration > Unsafe Cross-Origin Resource Sharing",
}
_CVSS_KEYS = {
    "xss": "xss_reflected",
    "sqli": "sql_injection",
    "sql": "sql_injection",
    "ssti": "ssti",
    "cmd": "command_injection",
    "command": "command_injection",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "lfi": "lfi",
    "traversal": "lfi",
    "redirect": "open_redirect",
    "cors": "cors_misconfiguration",
    "csrf": "csrf",
    "idor": "idor",
    "bola": "idor",
}
_SENSITIVE_NAME_RE = re.compile(
    r"auth|token|key|secret|session|sess|cookie|csrf|xsrf|signature|sig|passw|pwd|bearer|credential", re.I
)
# Generic shapes; whether a value is masked is decided on the name, in Python,
# so the patterns stay linear (no keyword alternation between open-ended runs).
_CURL_HEADER_RE = re.compile(r"""((?:-H|--header)\s+["']?)([A-Za-z0-9_-]{1,100})(\s*:\s*)([^"'\n]*)""")
_RAW_HEADER_RE = re.compile(r"(?m)^([A-Za-z0-9_-]{1,100})(\s*:[ \t]*)(.*)$")
_USER_FLAG_RE = re.compile(r"""((?:-u|--user)\s+["']?)([^"'\s]+)""")
_COOKIE_FLAG_RE = re.compile(r"""((?:-b|--cookie)\s+["']?)([^"'\n]+)""")
# Query strings and urlencoded bodies (--data 'password=...&user=...'): a pair can
# also start the string or follow a quote or whitespace.
_QUERY_PARAM_RE = re.compile(r"""(^|[?&;'"\s])([^=&\s"'#]{1,100})=([^&\s"'#]*)""")
# JSON keys, plain ("name":) or escaped inside a double-quoted shell argument
# (\"name\":). The value's extent is found by _json_value_end, not by a regex.
_JSON_KEY_RE = re.compile(r'(\\?")([^"\\]{1,100})\\?"\s*:\s*')
REDACTED = "<redacted>"
_LITERAL_STOP = set(",}] \t\r\n'\"\\")


def _escaped_string_end(text: str, i: int) -> int:
    """End of a JSON string written inside a double-quoted shell argument.

    Two layers of escaping: the shell turns ``\\\\`` into ``\\`` and ``\\"`` into
    ``"``, then JSON reads ``\\"`` as a quote inside the string. Walk shell
    pairs, track the JSON escape state, and end at a JSON-level closing quote.
    A bare ``"`` ends the shell argument itself, so the value is masked up to it.
    """
    n = len(text)
    json_escape = False
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in '\\"$`':
            char, width = text[i + 1], 2
        else:
            char, width = text[i], 1
        if json_escape:
            json_escape = False
        elif char == "\\":
            json_escape = True
        elif char == '"':
            return i + width if width == 2 else i
        i += width
    return n


def _json_value_end(text: str, start: int, escaped: bool) -> int:
    """Index just past the JSON value starting at ``start``, whatever its type."""
    n = len(text)
    if escaped and text.startswith('\\"', start):
        return _escaped_string_end(text, start + 2)
    if start < n and text[start] == '"':
        i = start + 1
        while i < n:
            if text[i] == "\\":
                i += 2
            elif text[i] == '"':
                return i + 1
            else:
                i += 1
        return n
    if start < n and text[start] in "{[":
        depth, i, in_string = 0, start, False
        while i < n:
            char = text[i]
            if in_string:
                if char == "\\":
                    i += 1
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
            elif char in "}]":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return n
    i = start
    while i < n and text[i] not in _LITERAL_STOP:
        i += 1
    return i


def _masked_value(value: str) -> str:
    if value.startswith('\\"'):
        return '\\"' + REDACTED + '\\"'
    if value.startswith('"'):
        return '"' + REDACTED + '"'
    return REDACTED


def _mask_json_values(text: str) -> str:
    """Mask every JSON value (string, number, literal, object, array) under a credential-like key."""
    parts: list[str] = []
    position = 0
    for match in _JSON_KEY_RE.finditer(text):
        if match.start() < position or not _sensitive(match.group(2)):
            continue
        value_start = match.end()
        value_end = _json_value_end(text, value_start, escaped=match.group(1) == '\\"')
        if value_end == value_start:
            continue
        parts.append(text[position:value_start])
        parts.append(_masked_value(text[value_start:value_end]))
        position = value_end
    parts.append(text[position:])
    return "".join(parts)


def finding_id(finding: dict[str, Any]) -> str:
    return hashlib.sha256(_fingerprint(finding).encode("utf-8")).hexdigest()[:12]


def _sensitive(name: str) -> bool:
    return bool(_SENSITIVE_NAME_RE.search(name))


def mask_secrets(text: str) -> str:
    """Mask credentials in a curl command or a raw HTTP request, by header and parameter name."""
    text = _CURL_HEADER_RE.sub(
        lambda m: m.group(1) + m.group(2) + m.group(3) + (REDACTED if _sensitive(m.group(2)) else m.group(4)), text
    )
    text = _RAW_HEADER_RE.sub(
        lambda m: m.group(1) + m.group(2) + (REDACTED if _sensitive(m.group(1)) else m.group(3)), text
    )
    text = _USER_FLAG_RE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _COOKIE_FLAG_RE.sub(lambda m: m.group(1) + REDACTED, text)
    text = _mask_json_values(text)
    return _QUERY_PARAM_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}=" + (REDACTED if _sensitive(m.group(2)) else m.group(3)), text
    )


def findings_with_module(data: Any) -> list[dict[str, Any]]:
    """Findings from a scan export, each carrying its module name (the ledger key needs it)."""
    results = data.get("results") if isinstance(data, dict) else data
    if isinstance(data, dict) and results is None:
        results = [{"module_name": "", "vulnerabilities": data.get("vulnerabilities") or []}]
    findings: list[dict[str, Any]] = []
    for result in results or []:
        if not isinstance(result, dict):
            continue
        if "vulnerabilities" not in result:
            findings.append(dict(result))
            continue
        module = str(result.get("module_name") or result.get("module") or "")
        for vuln in result.get("vulnerabilities") or []:
            if isinstance(vuln, dict):
                findings.append({**vuln, "module": vuln.get("module") or module})
    return findings


def _class_key(finding: dict[str, Any], table: dict[str, str]) -> str | None:
    text = f"{finding.get('type', '')} {finding.get('title', '')} {finding.get('module', '')}".lower()
    return next((value for key, value in table.items() if key in text), None)


def _cvss(finding: dict[str, Any]) -> tuple[float, str]:
    if finding.get("cvss_vector"):
        return float(finding.get("cvss_score") or 0.0), str(finding["cvss_vector"])
    key = _class_key(finding, _CVSS_KEYS)
    result = get_cvss_for_vulnerability(key) if key else None
    if result is not None:
        return result.score, result.vector_string
    return float(finding.get("cvss_score") or 0.0), ""


def _location(finding: dict[str, Any]) -> str:
    raw = finding.get("evidence")
    evidence: dict[str, Any] = raw if isinstance(raw, dict) else {}
    return str(evidence.get("url") or evidence.get("matched_at") or finding.get("url") or "")


def render_draft(finding: dict[str, Any], *, platform: str, program_name: str = "", target: str = "") -> str:
    raw_evidence = finding.get("evidence")
    evidence: dict[str, Any] = raw_evidence if isinstance(raw_evidence, dict) else {}
    location = _location(finding) or target
    score, vector = _cvss(finding)
    cwe = str(finding.get("cwe_id") or "")
    curl = mask_secrets(str(finding.get("poc_curl") or evidence.get("request") or ""))
    parameter = evidence.get("parameter") or evidence.get("param") or ""
    payload = evidence.get("payload") or evidence.get("injected") or ""

    lines = [f"# {finding.get('title', 'Security finding')}", ""]
    meta = [
        ("Program", program_name),
        ("Asset", location),
        ("Weakness", cwe),
        (
            "Severity",
            f"{str(finding.get('severity', 'unknown')).capitalize()}"
            + (f" (CVSS 3.1 {score:.1f}, `{vector}`)" if vector else ""),
        ),
    ]
    if platform == "bugcrowd":
        meta.append(("VRT (suggested)", _class_key(finding, _VRT) or "choose on submission"))
    lines += [f"**{label}:** {value}" for label, value in meta if value]
    lines += [f"**Draft id:** `{finding_id(finding)}` (SENTINEL ledger)", ""]

    lines += ["## Summary", "", str(finding.get("description") or finding.get("title") or ""), ""]
    lines += ["## Steps to reproduce", ""]
    steps = [
        f"Open or request `{location}`" + (f" with `{evidence.get('method')}`." if evidence.get("method") else ".")
    ]
    if parameter:
        steps.append(
            f"Set the `{parameter}` parameter to:"
            + (f"\n\n   ```\n   {payload}\n   ```" if payload else " the value below.")
        )
    if curl:
        steps.append("Or send the request directly:\n\n   ```bash\n   " + curl.replace("\n", "\n   ") + "\n   ```")
    steps.append(
        "Observe the response: "
        + str(evidence.get("proof") or evidence.get("observation") or "see the evidence below.")
    )
    lines += [f"{n}. {step}" for n, step in enumerate(steps, 1)] + [""]

    shown = {
        key: mask_secrets(value) if isinstance(value, str) else value
        for key, value in evidence.items()
        if key != "request" and isinstance(value, str | int | float | bool)
    }
    if shown:
        lines += ["## Evidence", "", "```json", json.dumps(shown, indent=2, default=str)[:4000], "```", ""]
    lines += [
        "## Impact",
        "",
        "<!-- Write what an attacker gains on this application: whose data, which action. "
        "Triage weighs this section most. -->",
        "",
    ]
    if finding.get("remediation"):
        lines += ["## Suggested fix", "", str(finding["remediation"]), ""]
    return "\n".join(lines)


@dataclass
class Ledger:
    program_id: str
    directory: Path = LEDGER_DIR

    @property
    def path(self) -> Path:
        return self.directory / f"{self.program_id}.json"

    def load(self) -> dict[str, dict[str, Any]]:
        if not self.path.is_file():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, entries: dict[str, dict[str, Any]]) -> None:
        ensure_private_dir(self.directory)
        write_private_text(self.path, json.dumps(entries, indent=2, sort_keys=True))

    def known(self, finding: dict[str, Any]) -> dict[str, Any] | None:
        return self.load().get(finding_id(finding))

    def record(self, finding: dict[str, Any], status: str = "drafted") -> str:
        entries = self.load()
        key = finding_id(finding)
        now = datetime.now(timezone.utc).isoformat()
        entry = entries.get(key) or {"first_seen": now}
        entry.update(
            {
                "title": str(finding.get("title") or ""),
                "severity": str(finding.get("severity") or ""),
                "location": _location(finding),
                "status": entry.get("status") if status == "drafted" and entry.get("status") else status,
                "updated": now,
            }
        )
        entries[key] = entry
        self._save(entries)
        return key

    def mark(self, key: str, status: str, link: str = "") -> dict[str, Any]:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        entries = self.load()
        if key not in entries:
            raise KeyError(key)
        entries[key].update({"status": status, "updated": datetime.now(timezone.utc).isoformat()})
        if link:
            entries[key]["link"] = link
        self._save(entries)
        return entries[key]


def select_findings(
    findings: list[dict[str, Any]],
    *,
    allows: Any,
    ledger: Ledger,
    min_severity: str = "low",
    include_known: bool = False,
    include_tentative: bool = False,
) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], str]]]:
    """Findings worth a draft, and the skipped ones with the reason."""
    threshold = SEVERITY_RANK.get(min_severity, 1)
    chosen: list[dict[str, Any]] = []
    skipped: list[tuple[dict[str, Any], str]] = []
    known = ledger.load()
    seen: set[str] = set()
    for finding in findings:
        key = finding_id(finding)
        location = _location(finding)
        if key in seen:
            continue
        seen.add(key)
        if SEVERITY_RANK.get(str(finding.get("severity", "info")).lower(), 0) < threshold:
            skipped.append((finding, "below severity threshold"))
        elif str(finding.get("confidence", "firm")).lower() == "tentative" and not include_tentative:
            skipped.append((finding, "tentative: confirm by hand first"))
        elif location and not allows(location)[0]:
            skipped.append((finding, f"out of program scope: {allows(location)[1]}"))
        elif key in known and not include_known:
            skipped.append((finding, f"already in ledger ({known[key].get('status', 'drafted')})"))
        else:
            chosen.append(finding)
    return chosen, skipped
