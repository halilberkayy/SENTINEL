"""Recurring scans that alert on what changed since the last run.

One cycle scans the target, compares the findings with the previous cycle's
(``scan_diff``), alerts on findings that are new and at least ``min_severity``,
and stores this run as the next baseline. The first cycle only records a
baseline, so starting to monitor a site does not page anyone for its existing
backlog. Every finding also goes to the configured SIEM sinks.

Run it from cron, a systemd timer or a scheduled CI job (one cycle per run), or
let ``sentinel-monitor --every 6h`` loop on its own.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_dast.utils.private_files import ensure_private_dir, write_private_text

from .alerting import Alert, _as_vuln_dicts, dispatch_alerts
from .scan_diff import _fingerprint, diff_scans
from .siem import export_findings

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_INTERVAL_RE = re.compile(r"^\s*(\d+)\s*([mhd])\s*$", re.I)
MIN_INTERVAL_SECONDS = 300

ScanFunction = Callable[[str], Awaitable[list[Any]]]


def parse_interval(text: str) -> int:
    """``30m``, ``6h`` or ``1d`` in seconds; at least five minutes."""
    match = _INTERVAL_RE.match(text or "")
    if not match:
        raise ValueError(f"Interval must look like 30m, 6h or 1d, got '{text}'")
    seconds = int(match.group(1)) * {"m": 60, "h": 3600, "d": 86400}[match.group(2).lower()]
    if seconds < MIN_INTERVAL_SECONDS:
        raise ValueError("Interval must be at least 5m: each cycle is a full scan.")
    return seconds


def scan_record(results: list[Any], url: str, scan_id: str) -> dict[str, Any]:
    """The persisted shape ``diff_scans`` reads."""
    modules = []
    for result in results:
        module, vulns = _as_vuln_dicts(result)
        modules.append({"module_name": module, "vulnerabilities": vulns})
    return {
        "scan_id": scan_id,
        "url": url,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "results": modules,
    }


def baseline_path(state_dir: str | Path, url: str) -> Path:
    slug = re.sub(r"[^a-z0-9]+", "-", url.lower()).strip("-")[:60]
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
    return Path(state_dir) / f"{slug}-{digest}.json"


async def run_cycle(
    scan: ScanFunction,
    url: str,
    state_dir: str | Path,
    *,
    min_severity: str = "medium",
    send: bool = True,
) -> dict[str, Any]:
    """One monitoring cycle. Returns what changed and what was sent."""
    threshold = SEVERITY_RANK.get(min_severity.lower(), 2)
    scan_id = f"monitor-{uuid.uuid4().hex[:12]}"
    current = scan_record(await scan(url), url, scan_id)

    ensure_private_dir(state_dir)
    path = baseline_path(state_dir, url)
    previous: dict[str, Any] | None = None
    if path.is_file():
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            previous = None

    outcome: dict[str, Any] = {"scan_id": scan_id, "url": url, "baseline": str(path)}
    new_ids: set[str] | None = None
    if previous is None:
        outcome.update({"first_run": True, "new": [], "resolved": [], "alerts": 0})
    else:
        diff = diff_scans(previous, current)
        new_ids = {_fingerprint(f) for f in diff["new_findings"]}
        new = [
            f for f in diff["new_findings"] if SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold
        ]
        outcome.update(
            {
                "first_run": False,
                "trend": diff["trend"],
                "risk_delta": diff["risk_delta"],
                "new": new,
                "new_below_threshold": len(diff["new_findings"]) - len(new),
                "resolved": diff["resolved_findings"],
                "alerts": len(new),
            }
        )
        if new and send:
            alerts = [
                Alert(
                    severity=str(f.get("severity", "medium")).lower(),
                    category="regression",
                    title=str(f.get("title", "New finding")),
                    target=url,
                    module=str(f.get("module", "")),
                    detail=f"New since scan {previous.get('scan_id')} ({previous.get('finished_at', 'unknown time')}).",
                )
                for f in new
            ]
            outcome["dispatch"] = await dispatch_alerts(alerts, scan_id=scan_id)

    if send:
        outcome["siem"] = await export_findings(current["results"], url, scan_id=scan_id, new_ids=new_ids)
    write_private_text(path, json.dumps(current, indent=2, default=str))
    return outcome
