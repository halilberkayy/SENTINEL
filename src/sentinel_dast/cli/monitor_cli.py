"""sentinel-monitor: scan on a schedule and alert on new findings.

    # one cycle, e.g. from cron or a scheduled CI job
    sentinel-monitor --url https://app.example.com --profile config

    # keep running, one cycle every six hours
    sentinel-monitor --url https://app.example.com --profile bounty --every 6h

Alerts go to SENTINEL_ALERT_WEBHOOK and the incident tracker; every finding
goes to the SIEM sinks configured in the environment (see core/siem.py).
Exit code 3 with --fail-on-new when a cycle finds something new.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import click
from rich.console import Console

from sentinel_dast.core.config import Config
from sentinel_dast.core.monitor import parse_interval, run_cycle

console = Console()


def _make_scan(modules: list[str], scope: tuple[str, ...], license_key: str | None, license_file: str | None) -> Any:
    async def scan(url: str) -> list[Any]:
        from sentinel_dast.core.scanner_engine import ScannerEngine
        from sentinel_dast.core.security.licensing import LicenseManager

        engine = ScannerEngine(
            Config(), license_manager=LicenseManager(license_token=license_key, license_file=license_file)
        )
        engine.scope_domains = list(scope)
        return await engine.scan_target(url, modules)

    return scan


def _report(outcome: dict[str, Any]) -> None:
    if outcome["first_run"]:
        console.print(
            f"[cyan]Baseline recorded[/cyan] for {outcome['url']} ({outcome['baseline']}). No alerts on the first run."
        )
    else:
        console.print(
            f"[bold]{outcome['url']}[/bold]: {len(outcome['new'])} new, {len(outcome['resolved'])} resolved, "
            f"trend {outcome['trend']} (risk {outcome['risk_delta']:+d})"
        )
        for finding in outcome["new"]:
            console.print(f"  [red]NEW[/red] [{finding.get('severity', '?')}] {finding.get('title', '')}")
        for finding in outcome["resolved"]:
            console.print(f"  [green]RESOLVED[/green] [{finding.get('severity', '?')}] {finding.get('title', '')}")
    for sink, status in (outcome.get("siem") or {}).items():
        console.print(f"  SIEM {sink}: {status}")


@click.command()
@click.option("--url", "-u", required=True, help="Target to monitor (authorized targets only).")
@click.option("--modules", "-m", default=None, help="Comma-separated module ids. Overrides --profile.")
@click.option(
    "--profile",
    type=click.Choice(["bounty", "bounty_full", "recon", "api", "config", "injection"]),
    default="config",
    show_default=True,
)
@click.option("--scope", multiple=True, help="Extra domain the scan may touch. Repeatable.")
@click.option("--state-dir", default="output/monitor", show_default=True, help="Where baselines are kept.")
@click.option(
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="medium",
    show_default=True,
    help="New findings below this do not alert (they still reach the SIEM).",
)
@click.option("--every", default=None, help="Loop: run a cycle every 30m / 6h / 1d (at least 5m).")
@click.option("--fail-on-new", is_flag=True, default=False, help="Exit 3 when a cycle finds new alerts.")
@click.option("--json", "json_out", is_flag=True, default=False, help="Print each cycle's outcome as JSON.")
@click.option("--license-key", envvar="SENTINEL_LICENSE_KEY", default=None)
@click.option("--license-file", type=click.Path(dir_okay=False, exists=True), default=None)
def main(
    url: str,
    modules: str | None,
    profile: str,
    scope: tuple[str, ...],
    state_dir: str,
    min_severity: str,
    every: str | None,
    fail_on_new: bool,
    json_out: bool,
    license_key: str | None,
    license_file: str | None,
) -> None:
    """Scan on a schedule; alert only on findings that are new since the last run."""
    from sentinel_dast.core.scan_templates import PROFILES

    try:
        interval = parse_interval(every) if every else None
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="--every") from exc
    selected = [m.strip() for m in modules.split(",") if m.strip()] if modules else list(PROFILES[profile])
    scan = _make_scan(selected, scope, license_key, license_file)

    async def loop() -> int:
        while True:
            outcome = await run_cycle(scan, url, state_dir, min_severity=min_severity)
            if json_out:
                click.echo(json.dumps(outcome, default=str))
            else:
                _report(outcome)
            if interval is None:
                return 3 if fail_on_new and outcome["alerts"] else 0
            await asyncio.sleep(interval)

    sys.exit(asyncio.run(loop()))


if __name__ == "__main__":
    main()
