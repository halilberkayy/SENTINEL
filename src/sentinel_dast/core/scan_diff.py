"""
Scan Diff & Regression Tracker for SENTINEL.

Compares two completed scans (baseline vs current) and classifies findings into:
  - new_findings: present in current scan, absent in baseline
  - resolved_findings: present in baseline, absent in current (fixed)
  - persistent_findings: present in both scans
Computes severity delta and overall posture trend ('improved', 'regressed', 'unchanged').
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

_SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}


def _extract_findings(scan_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten findings from a persisted scan record."""
    flattened: list[dict[str, Any]] = []
    for mod_result in scan_data.get("results", []):
        if not isinstance(mod_result, dict):
            continue
        mod_name = str(mod_result.get("module") or mod_result.get("module_name") or "unknown")
        for vuln in mod_result.get("vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            item = dict(vuln)
            item.setdefault("module", mod_name)
            flattened.append(item)
    return flattened


def _fingerprint(vuln: dict[str, Any]) -> str:
    cwe = str(vuln.get("cwe_id") or "").upper().strip()
    title = re.sub(r"[^a-z0-9]+", " ", str(vuln.get("title") or "").lower()).strip()
    mod = str(vuln.get("module") or "").lower().strip()
    ev = vuln.get("evidence") if isinstance(vuln.get("evidence"), dict) else {}
    loc = str(ev.get("url") or ev.get("matched_at") or ev.get("file") or "").lower().strip()
    return f"{cwe}|{mod}|{title[:80]}|{loc[:120]}"


def _risk_score(findings: list[dict[str, Any]]) -> int:
    return sum(_SEVERITY_WEIGHT.get(str(f.get("severity", "info")).lower(), 0) for f in findings)


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(str(f.get("severity", "info")).lower() for f in findings)
    return {sev: counts.get(sev, 0) for sev in ("critical", "high", "medium", "low", "info")}


def diff_scans(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare baseline scan against current scan and return regression diff report."""
    base_list = _extract_findings(baseline)
    curr_list = _extract_findings(current)

    base_map = {_fingerprint(f): f for f in base_list}
    curr_map = {_fingerprint(f): f for f in curr_list}

    new_findings = [curr_map[k] for k in curr_map if k not in base_map]
    resolved_findings = [base_map[k] for k in base_map if k not in curr_map]
    persistent_findings = [curr_map[k] for k in curr_map if k in base_map]

    base_risk = _risk_score(base_list)
    curr_risk = _risk_score(curr_list)
    risk_delta = curr_risk - base_risk

    if risk_delta < 0 or (risk_delta == 0 and len(resolved_findings) > len(new_findings)):
        trend = "improved"
    elif risk_delta > 0 or (risk_delta == 0 and len(new_findings) > len(resolved_findings)):
        trend = "regressed"
    else:
        trend = "unchanged"

    return {
        "baseline_scan_id": baseline.get("scan_id"),
        "current_scan_id": current.get("scan_id"),
        "baseline_url": baseline.get("url"),
        "current_url": current.get("url"),
        "trend": trend,
        "risk_delta": risk_delta,
        "summary": {
            "baseline_total": len(base_map),
            "current_total": len(curr_map),
            "new_count": len(new_findings),
            "resolved_count": len(resolved_findings),
            "persistent_count": len(persistent_findings),
            "new_severity": _severity_counts(new_findings),
            "resolved_severity": _severity_counts(resolved_findings),
        },
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persistent_findings": persistent_findings,
    }
