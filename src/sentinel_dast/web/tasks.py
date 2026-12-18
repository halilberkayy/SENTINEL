"""Background jobs started by the dashboard: scans, playbooks, external tools and AI reports."""

import asyncio
import logging
import os
from typing import Any

from sentinel_dast.core.security.licensing import get_license_manager

from .state import playbook_runs, scan_manager

logger = logging.getLogger(__name__)


async def _run_playbook_task(run_id: str, playbook_id: str, url: str, scope: list[str]) -> None:
    from sentinel_dast.core.playbooks import PlaybookRunner, get_playbook

    pb = get_playbook(playbook_id)
    runner = PlaybookRunner(config=scan_manager.config, license_manager=get_license_manager())

    async def on_event(ev: dict[str, Any]) -> None:
        if ev.get("type") == "playbook_start" and isinstance(ev.get("state"), dict):
            playbook_runs[run_id] = ev["state"]
        elif ev.get("type") in {"playbook_stage_start", "playbook_stage_complete"}:
            idx = ev.get("stage_index")
            if isinstance(idx, int) and run_id in playbook_runs and idx < len(playbook_runs[run_id]["stages"]):
                playbook_runs[run_id]["stages"][idx] = ev["stage"]
                playbook_runs[run_id]["status"] = "running"
                if "total_vulnerabilities" in ev:
                    playbook_runs[run_id]["total_vulnerabilities"] = ev["total_vulnerabilities"]
        await scan_manager.broadcast(ev)

    try:
        report = await runner.run(playbook_id, url, event_callback=on_event, run_id=run_id, scope_domains=scope)
        playbook_runs[run_id] = report
        scan_manager.save_scan_results(run_id, url, pb.all_modules if pb else [], report.get("results", []))
    except Exception as exc:
        if run_id in playbook_runs:
            playbook_runs[run_id]["status"] = "failed"
            playbook_runs[run_id]["error"] = str(exc)
        await scan_manager.broadcast({"type": "playbook_error", "run_id": run_id, "error": str(exc)})


async def run_scan_task(scan_id: str, url: str, modules: list[str], auto: bool = False) -> None:
    """Execute a vulnerability scan in the background."""
    if scan_id in scan_manager.active_scans:
        scan_manager.active_scans[scan_id]["status"] = "running"
    try:

        async def module_result_callback(r: Any) -> None:
            vulns = []
            for v in r.vulnerabilities:
                vulns.append(
                    {
                        "title": v.get("title", "Unknown Issue"),
                        "severity": v.get("severity", "info"),
                        "description": v.get("description", ""),
                        "remediation": v.get("remediation", ""),
                        "evidence": v.get("evidence", {}),
                        "type": v.get("type", "unknown"),
                        "cvss_score": v.get("cvss_score", 0),
                        "cvss_vector": v.get("cvss_vector", ""),
                        "cwe_id": v.get("cwe_id", ""),
                        "confidence": v.get("confidence", "firm"),
                    }
                )
            await scan_manager.broadcast(
                {
                    "type": "module_result",
                    "scan_id": scan_id,
                    "module": r.module_name,
                    "status": r.status,
                    "vulnerabilities": vulns,
                }
            )

        results = await scan_manager.engine.scan_target(
            url,
            modules,
            progress_callback=lambda m, s, p: asyncio.create_task(
                scan_manager.broadcast(
                    {"type": "progress", "scan_id": scan_id, "module": m, "status": s, "percentage": p}
                )
            ),
            result_callback=module_result_callback,
            auto=auto,
        )

        await scan_manager.broadcast(
            {
                "type": "progress",
                "scan_id": scan_id,
                "module": "ChainAnalyzer",
                "status": "Running post-scan correlation analysis...",
                "percentage": 95,
            }
        )

        final_results = []
        for r in results:
            vulns = []
            for v in r.vulnerabilities:
                vulns.append(
                    {
                        "title": v.get("title", "Unknown Issue"),
                        "severity": v.get("severity", "info"),
                        "description": v.get("description", ""),
                        "remediation": v.get("remediation", ""),
                        "evidence": v.get("evidence", {}),
                        "type": v.get("type", "unknown"),
                        "cvss_score": v.get("cvss_score", 0),
                        "cvss_vector": v.get("cvss_vector", ""),
                        "cwe_id": v.get("cwe_id", ""),
                        "confidence": v.get("confidence", "firm"),
                    }
                )
            final_results.append({"module": r.module_name, "status": r.status, "vulnerabilities": vulns})

        scan_manager.save_scan_results(scan_id, url, modules, final_results)
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "completed"
            scan_manager.active_scans[scan_id]["progress"] = 100
            scan_manager.active_scans[scan_id]["results"] = final_results

        # ── Alerting: push serious findings out (webhook + Blue Team incidents) ──
        try:
            from sentinel_dast.core.alerting import classify_alerts, dispatch_alerts
            from sentinel_dast.core.cve import cve_alerts_from_results

            alerts = classify_alerts(results, url)
            alerts.extend(await cve_alerts_from_results(results, url))
            if alerts:
                dispatch_summary = await dispatch_alerts(alerts, scan_id=scan_id)
                await scan_manager.broadcast(
                    {
                        "type": "alerts",
                        "scan_id": scan_id,
                        "count": len(alerts),
                        "alerts": [a.to_dict() for a in alerts],
                        "dispatch": dispatch_summary,
                    }
                )
        except Exception as alert_error:
            logger.warning(f"Alerting step failed: {alert_error}")

        # ── SIEM export: every finding as one event (Splunk / Elastic / JSONL) ──
        try:
            from sentinel_dast.core.siem import export_findings

            siem_status = await export_findings(results, url, scan_id=scan_id)
            if siem_status:
                await scan_manager.broadcast({"type": "siem", "scan_id": scan_id, "status": siem_status})
        except Exception as siem_error:  # noqa: BLE001 - export must not fail the scan
            logger.warning(f"SIEM export failed: {siem_error}")

        from sentinel_dast.reporting.ai_narrator import is_external_ai_opt_in_enabled

        await scan_manager.broadcast(
            {
                "type": "complete",
                "scan_id": scan_id,
                "results": final_results,
                "summary": scan_manager.engine.get_scan_summary(),
                "ai_available": bool(os.getenv("GOOGLE_AI_API_KEY")) and is_external_ai_opt_in_enabled(),
            }
        )

    except Exception as e:
        import traceback

        traceback.print_exc()
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "failed"
            scan_manager.active_scans[scan_id]["error"] = str(e)
        await scan_manager.broadcast({"type": "error", "scan_id": scan_id, "message": str(e)})


WORDLIST_ROOTS = ("wordlists", "output/wordlists")


def resolve_tool_wordlist(name: str) -> str | None:
    """Resolve a user-supplied wordlist to a .txt file under the bundled or generated wordlist folders.

    The path is handed to ffuf, which sends each line to the target; an
    arbitrary path would let a dashboard user stream any local file there.
    """
    from pathlib import Path

    candidate = Path(name)
    for root in WORDLIST_ROOTS:
        base = Path(root).resolve()
        for path in (candidate, base / candidate.name):
            resolved = path.resolve() if path.is_absolute() else (Path.cwd() / path).resolve()
            if resolved.suffix == ".txt" and resolved.is_file() and resolved.is_relative_to(base):
                return str(resolved)
    return None


async def _run_tool_task(
    scan_id: str, tool: str, target: str, profile: str = "quick", options: dict[str, Any] | None = None
) -> None:
    """Run an external tool scan in the background."""
    options = options or {}
    try:
        from sentinel_dast.core.config import Config
        from sentinel_dast.core.http_client import HTTPClient

        config = Config()
        http_client = HTTPClient(config.network)

        scanner_class = None
        if tool == "nmap":
            from sentinel_dast.modules.nmap_scanner import NmapScanner

            scanner_class = NmapScanner
        elif tool == "gobuster":
            from sentinel_dast.modules.gobuster_scanner import GobusterScanner

            scanner_class = GobusterScanner
        elif tool == "nikto":
            from sentinel_dast.modules.nikto_scanner import NiktoScanner

            scanner_class = NiktoScanner
        elif tool == "wordlist":
            from sentinel_dast.modules.wordlist_builder import WordlistBuilder

            scanner_class = WordlistBuilder
        elif tool == "nuclei":
            from sentinel_dast.modules.nuclei_scanner import NucleiScanner

            scanner_class = NucleiScanner
        elif tool == "ffuf":
            from sentinel_dast.modules.ffuf_scanner import FFufScanner

            scanner_class = FFufScanner

        if scanner_class:
            # Requests made through the shared client stay on the target host,
            # same as a regular scan.
            bind_url = target if "://" in target else f"https://{target}"
            http_client.bind_scope(bind_url)
            await http_client.start()
            try:
                scanner: Any = scanner_class(config, http_client)
                if tool == "nmap":
                    result = await scanner.scan(target, profile=profile)
                elif tool == "nuclei":
                    result = await scanner.scan(
                        target, severity=profile or "critical,high,medium,low", tags=options.get("tags") or None
                    )
                elif tool == "ffuf":
                    result = await scanner.scan(
                        target, wordlist=options.get("wordlist"), threads=int(options.get("threads") or 20)
                    )
                else:
                    result = await scanner.scan(target)
            finally:
                # Close the session even when the tool raises, or every failed run leaks one.
                await http_client.close()

            if scan_id in scan_manager.active_scans:
                scan_manager.active_scans[scan_id]["status"] = "completed"
            await scan_manager.broadcast({"type": "tool_complete", "scan_id": scan_id, "tool": tool, "result": result})
    except Exception as e:
        if scan_id in scan_manager.active_scans:
            scan_manager.active_scans[scan_id]["status"] = "failed"
        await scan_manager.broadcast({"type": "tool_error", "scan_id": scan_id, "tool": tool, "error": str(e)})


async def _generate_ai_report_task(
    scan_id: str,
    scan_results: dict,
    report_type: str,
    language: str,
    allow_external_ai: bool = False,
) -> None:
    """Generate AI-powered report in background using allowlisted, sanitized scan summaries."""
    try:
        from sentinel_dast.reporting.ai_narrator import AINarrator, AIProvider, NarratorConfig

        config = NarratorConfig(
            provider=AIProvider.GEMINI,
            api_key=os.getenv("GOOGLE_AI_API_KEY"),
            model=os.getenv("AI_MODEL", "models/gemini-2.5-flash"),
            language=language,
            allow_external_ai=allow_external_ai,
        )

        narrator = AINarrator(config)
        await narrator.initialize()

        if report_type == "executive":
            report = await narrator.generate_executive_summary(scan_results)
            report_data = {"executive_summary": report}
        elif report_type == "technical":
            report = await narrator.generate_technical_report(scan_results)
            report_data = {"technical_report": report}
        elif report_type == "risk":
            report = await narrator.generate_risk_narrative(scan_results)
            report_data = {"risk_narrative": report}
        else:
            report_data = await narrator.generate_full_report(scan_results)

        await scan_manager.broadcast(
            {
                "type": "ai_report",
                "scan_id": scan_id,
                "report_type": report_type,
                "data": report_data,
                "status": "complete",
            }
        )
    except Exception as e:
        import traceback

        traceback.print_exc()
        await scan_manager.broadcast({"type": "ai_report", "scan_id": scan_id, "status": "error", "message": str(e)})
