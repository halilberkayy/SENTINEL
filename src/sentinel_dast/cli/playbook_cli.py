"""
SENTINEL Autonomous Playbook CLI (`sentinel-playbook`).

Run structured, multi-stage corporate assessment scenarios sequentially from
the terminal or CI/CD pipelines with live stage progress and Ed25519 licensing.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import click
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_dast.core.exceptions import LicenseError, ScannerException
from sentinel_dast.core.playbooks import PlaybookRunner, get_playbook, list_playbooks
from sentinel_dast.core.security.licensing import LicenseManager

console = Console()


@click.group()
def playbook_cli() -> None:
    """Run autonomous multi-stage corporate security assessment playbooks."""


@playbook_cli.command("list")
def list_cmd() -> None:
    """List all 8 corporate security assessment playbooks and their license requirements."""
    items = list_playbooks()
    table = Table(
        title="SENTINEL Corporate Assessment Playbooks",
        box=box.SIMPLE_HEAD,
        border_style="bright_black",
        header_style="bold dim",
        show_edge=False,
    )
    table.add_column("Playbook ID", style="white", width=28)
    table.add_column("Scenario", style="dim", width=30)
    table.add_column("Stages", justify="right", width=7)
    table.add_column("Modules", justify="right", width=8)
    table.add_column("Tier", width=16)

    for pb in items:
        if pb["requires_license"]:
            tier_cell = "[green]PRO (Licensed)[/green]" if not pb["locked"] else "[red]PRO (Locked)[/red]"
        else:
            tier_cell = "[cyan]Defensive (Free)[/cyan]"
        table.add_row(pb["id"], pb["scenario"], str(len(pb["stages"])), str(pb["module_count"]), tier_cell)

    console.print(table)


@playbook_cli.command("inspect")
@click.argument("playbook_id")
def inspect_cmd(playbook_id: str) -> None:
    """Inspect all sequential stages and modules inside a playbook."""
    pb = get_playbook(playbook_id)
    if pb is None:
        console.print(f"[red]Unknown playbook: {playbook_id}[/red]")
        sys.exit(1)

    console.print(
        Panel(
            f"[bold white]{pb.name}[/bold white]\n"
            f"[dim]{pb.description}[/dim]\n\n"
            f"Tier: {'Offensive (Ed25519 License Required)' if pb.requires_license else 'Defensive (Free)'}\n"
            f"Estimated Time: {pb.estimated_time}\n"
            f"CLI Command: [cyan]{pb.cli_command()}[/cyan]",
            border_style="bright_black",
            box=box.ROUNDED,
        )
    )
    table = Table(box=box.SIMPLE_HEAD, border_style="bright_black", header_style="bold dim", show_edge=False)
    table.add_column("Stage", style="white")
    table.add_column("Modules", style="cyan")
    table.add_column("Enrichment", style="dim")
    for stage in pb.stages:
        extras = []
        if stage.run_hardening:
            extras.append("Hardening")
        if stage.run_kev_match:
            extras.append("CISA KEV 2026")
        table.add_row(stage.name, ", ".join(stage.modules), ", ".join(extras) or "—")
    console.print(table)


@playbook_cli.command("run")
@click.argument("playbook_id")
@click.option("--url", "-u", required=True, help="Authorized target URL")
@click.option("--scope", multiple=True, help="Additional authorized scope domains")
@click.option("--license-file", type=click.Path(exists=True, dir_okay=False), default=None, help="Path to .lic file")
@click.option("--out", "-o", type=click.Path(dir_okay=False), default=None, help="Optional JSON report output path")
def run_cmd(playbook_id: str, url: str, scope: tuple[str, ...], license_file: str | None, out: str | None) -> None:
    """Execute an autonomous corporate playbook stage-by-stage against an authorized target."""
    lic_mgr = LicenseManager(license_file=license_file) if license_file else LicenseManager()
    runner = PlaybookRunner(license_manager=lic_mgr)

    def on_event(ev: dict) -> None:
        etype = ev.get("type")
        if etype == "playbook_stage_start":
            st = ev["stage"]
            console.print(
                f"[dim]→ Running[/dim] [bold white]{st['name']}[/bold white] ({len(st['modules'])} modules)..."
            )
        elif etype == "playbook_stage_complete":
            st = ev["stage"]
            console.print(
                f"  [green]✓ Completed[/green] {st['name']} — "
                f"{st['findings_count']} finding(s) in {st['duration_seconds']}s"
            )

    try:
        report = asyncio.run(runner.run(playbook_id, url, event_callback=on_event, scope_domains=list(scope)))
    except LicenseError as exc:
        console.print(
            Panel(f"[bold red]{exc.message}[/bold red]", title="OFFENSIVE LICENSE REQUIRED", border_style="red")
        )
        sys.exit(2)
    except ScannerException as exc:
        console.print(f"[red]Playbook error: {exc}[/red]")
        sys.exit(1)

    console.print(
        Panel(
            f"[bold green]Playbook completed[/bold green] ({report['duration_seconds']}s)\n"
            f"Run ID: {report['run_id']}\n"
            f"Total Findings: {report['total_vulnerabilities']}\n"
            f"Hardening Grade: {report.get('hardening_grade') or 'N/A'} ({report.get('hardening_score') or '—'}/100)\n"
            f"CISA KEV Matches: {report.get('kev_matches', 0)}\n"
            f"SHA-256 Evidence ID: {report.get('evidence_id') or 'N/A'}",
            border_style="green",
            box=box.ROUNDED,
        )
    )

    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        console.print(f"[dim]Report written to {path}[/dim]")
