"""Send every finding to a SIEM as one event: Splunk HEC, Elasticsearch, or a JSON-lines file.

The alert webhook only carries what should page someone. A SIEM wants all of
it, to correlate scan findings with traffic and to track them over time. Each
sink is enabled by environment variables and failures are reported, never raised:

    SENTINEL_SPLUNK_HEC_URL     https://splunk.example.com:8088
    SENTINEL_SPLUNK_HEC_TOKEN   HEC token (sent as "Authorization: Splunk <token>")
    SENTINEL_SPLUNK_INDEX       optional index

    SENTINEL_ELASTIC_URL        https://es.example.com:9200
    SENTINEL_ELASTIC_API_KEY    encoded API key (sent as "Authorization: ApiKey <key>")
    SENTINEL_ELASTIC_INDEX      default logs-sentinel.findings-default (a data stream)

    SENTINEL_SIEM_JSONL         path of a JSON-lines file, owner-only, appended to.
                                Point a Wazuh agent (<localfile> with log_format json),
                                Filebeat or Vector at it.

Events use Elastic Common Schema field names where one fits, so the same
document works in Splunk, Elastic and Wazuh without a mapping step.
"""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp
import structlog

from .alerting import _as_vuln_dicts
from .scan_diff import _fingerprint

logger = structlog.get_logger()

SEVERITY_NUMBER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
DEFAULT_ELASTIC_INDEX = "logs-sentinel.findings-default"
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=20)
MAX_EVENTS = 5000


def build_events(
    results: Any, target: str, scan_id: str | None = None, new_ids: set[str] | None = None
) -> list[dict[str, Any]]:
    """One event per finding, from ScanResult objects or their dict form.

    ``new_ids`` (vulnerability ids new since the last scheduled scan) marks each
    event ``sentinel.monitor: new`` or ``seen``; without it the field is left out.
    """
    stamp = datetime.now(timezone.utc).isoformat()
    events: list[dict[str, Any]] = []
    for result in results or []:
        module, vulns = _as_vuln_dicts(result)
        for vuln in vulns:
            severity = str(vuln.get("severity") or "info").lower()
            raw_evidence = vuln.get("evidence")
            evidence: dict[str, Any] = raw_evidence if isinstance(raw_evidence, dict) else {}
            location = str(evidence.get("url") or evidence.get("matched_at") or target)
            finding_id = _fingerprint({**vuln, "module": module})
            events.append(
                {
                    "@timestamp": stamp,
                    "message": f"[{severity.upper()}] {vuln.get('title', 'Security finding')} at {location}",
                    "event": {
                        "kind": "alert",
                        "category": ["vulnerability"],
                        "type": ["info"],
                        "module": "sentinel",
                        "dataset": "sentinel.findings",  # matches the default data stream
                        "severity": SEVERITY_NUMBER.get(severity, 0),
                    },
                    "vulnerability": {
                        "id": finding_id,
                        "category": [str(vuln.get("type") or "unknown")],
                        "description": str(vuln.get("title") or ""),
                        "severity": severity,
                        "classification": "CVSS",
                        "score": {"base": float(vuln.get("cvss_score") or 0.0)},
                        "enumeration": "CWE",
                        "reference": str(vuln.get("cwe_id") or ""),
                    },
                    "url": {"full": location},
                    "sentinel": {
                        "scan_id": scan_id,
                        "target": target,
                        "module": module,
                        "confidence": str(vuln.get("confidence") or "firm"),
                    },
                }
            )
            if new_ids is not None:
                events[-1]["sentinel"]["monitor"] = "new" if finding_id in new_ids else "seen"
            if len(events) >= MAX_EVENTS:
                return events
    return events


async def send_splunk(
    events: list[dict[str, Any]], url: str, token: str, *, index: str | None = None, verify_tls: bool = True
) -> str:
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/services/collector/event"):
        endpoint += "/services/collector/event"
    host = socket.gethostname()
    packets = []
    for event in events:
        packet: dict[str, Any] = {
            "time": datetime.fromisoformat(event["@timestamp"]).timestamp(),
            "host": host,
            "source": "sentinel",
            "sourcetype": "sentinel:finding",
            "event": event,
        }
        if index:
            packet["index"] = index
        packets.append(json.dumps(packet, default=str))
    async with aiohttp.ClientSession(timeout=REQUEST_TIMEOUT) as session:
        async with session.post(
            endpoint,
            data="\n".join(packets),
            headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
            ssl=verify_tls,
        ) as response:
            if response.status >= 300:
                return f"failed (HTTP {response.status})"
    return f"sent {len(events)}"


async def send_elastic(
    events: list[dict[str, Any]], url: str, api_key: str, *, index: str = DEFAULT_ELASTIC_INDEX, verify_tls: bool = True
) -> str:
    lines = []
    for event in events:
        lines.append('{"create":{}}')
        lines.append(json.dumps(event, default=str))
    body = "\n".join(lines) + "\n"  # the bulk API needs a trailing newline
    async with aiohttp.ClientSession(timeout=REQUEST_TIMEOUT) as session:
        async with session.post(
            f"{url.rstrip('/')}/{index}/_bulk",
            data=body,
            headers={"Authorization": f"ApiKey {api_key}", "Content-Type": "application/x-ndjson"},
            ssl=verify_tls,
        ) as response:
            if response.status >= 300:
                return f"failed (HTTP {response.status})"
            payload = await response.json(content_type=None)
    if isinstance(payload, dict) and payload.get("errors"):
        failed = sum(1 for item in payload.get("items", []) if (item.get("create") or {}).get("error"))
        return f"partial ({len(events) - failed} sent, {failed} rejected)"
    return f"sent {len(events)}"


def write_jsonl(events: list[dict[str, Any]], path: str | Path) -> str:
    """Append events to an owner-only JSON-lines file (created with mode 0600)."""
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, default=str) + "\n")
    return f"written {len(events)}"


async def export_findings(
    results: Any,
    target: str,
    scan_id: str | None = None,
    env: Mapping[str, str] | None = None,
    new_ids: set[str] | None = None,
) -> dict[str, str]:
    """Send findings to every configured sink. Returns a status per sink; never raises."""
    env = os.environ if env is None else env
    events = build_events(results, target, scan_id, new_ids)
    if not events:
        return {}
    verify_tls = env.get("SENTINEL_SIEM_VERIFY_TLS", "true").lower() not in {"0", "false", "no"}
    status: dict[str, str] = {}

    if env.get("SENTINEL_SPLUNK_HEC_URL") and env.get("SENTINEL_SPLUNK_HEC_TOKEN"):
        try:
            status["splunk"] = await send_splunk(
                events,
                env["SENTINEL_SPLUNK_HEC_URL"],
                env["SENTINEL_SPLUNK_HEC_TOKEN"],
                index=env.get("SENTINEL_SPLUNK_INDEX") or None,
                verify_tls=verify_tls,
            )
        except Exception as exc:  # noqa: BLE001 - a SIEM outage must not fail the scan
            status["splunk"] = f"failed ({type(exc).__name__})"
    if env.get("SENTINEL_ELASTIC_URL") and env.get("SENTINEL_ELASTIC_API_KEY"):
        try:
            status["elastic"] = await send_elastic(
                events,
                env["SENTINEL_ELASTIC_URL"],
                env["SENTINEL_ELASTIC_API_KEY"],
                index=env.get("SENTINEL_ELASTIC_INDEX") or DEFAULT_ELASTIC_INDEX,
                verify_tls=verify_tls,
            )
        except Exception as exc:  # noqa: BLE001
            status["elastic"] = f"failed ({type(exc).__name__})"
    if env.get("SENTINEL_SIEM_JSONL"):
        try:
            status["jsonl"] = write_jsonl(events, env["SENTINEL_SIEM_JSONL"])
        except OSError as exc:
            status["jsonl"] = f"failed ({type(exc).__name__})"

    for sink, outcome in status.items():
        (logger.warning if outcome.startswith(("failed", "partial")) else logger.info)(
            "SIEM export", sink=sink, outcome=outcome, events=len(events)
        )
    return status
