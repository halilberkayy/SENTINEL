"""
SENTINEL Repo Security Audit CLI (`sentinel-audit`).

Read-only, offline single-pass repository audit covering multi-framework endpoint
& auth-guard inventory, multi-language static patterns, git-tracked secrets/.env,
supply-chain hygiene, and GitHub Actions CI/CD risks, with direct PDF/MD/TXT/JSON
export (zero external AI calls).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_dast.blueteam.repo_audit import audit_repository, repo_audit_to_scan_dict
from sentinel_dast.reporting.offline_report import (
    render_markdown_report,
    render_pdf_report,
    render_plain_txt_report,
)

console = Console()

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _should_fail(severity_counts: dict[str, int], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _SEVERITY_RANK[fail_on]
    return any(count > 0 and _SEVERITY_RANK.get(sev, 0) >= threshold for sev, count in severity_counts.items())


def _render_rich_summary(result: dict) -> None:
    ep = result["endpoints"]
    sec = result["secrets"]
    sc = result["supply_chain"]
    counts = result["severity_counts"]

    console.print(
        Panel(
            f"[bold]Repository:[/bold] {result['repo_path']}\n"
            f"[bold]Files Scanned:[/bold] {result['files_scanned']}   "
            f"[bold]Audit Score:[/bold] [cyan]{result['score']}/100[/cyan]\n"
            f"[bold]Severity:[/bold] "
            f"[red]Critical: {counts['critical']}[/red] | "
            f"[orange1]High: {counts['high']}[/orange1] | "
            f"[yellow]Medium: {counts['medium']}[/yellow] | "
            f"[blue]Low: {counts['low']}[/blue] | "
            f"Info: {counts['info']}\n"
            f"[bold]Endpoints:[/bold] {ep['total']} total "
            f"([red]{ep['unguarded_count']} without file/line auth guard[/red], {ep['guarded_count']} guarded)\n"
            f"[bold]Secrets / .env:[/bold] {len(sec['masked_candidates'])} masked candidates, "
            f"{len(sec['tracked_env_files'])} tracked .env files\n"
            f"[bold]Lockfiles:[/bold] {', '.join(sc['lockfiles']) or 'none'}   "
            f"[bold]CI/CD Findings:[/bold] {len(result['ci_cd'])}",
            title="[bold cyan]SENTINEL Repo Security Audit (Offline · No AI)[/bold cyan]",
            border_style="cyan",
        )
    )

    if ep["unguarded"]:
        ep_table = Table(title="Unguarded Endpoints (Verify Intended Access Control)", show_lines=False)
        ep_table.add_column("Location", style="cyan")
        ep_table.add_column("Endpoint", style="white")
        ep_table.add_column("Framework", style="magenta")
        for item in ep["unguarded"][:15]:
            ep_table.add_row(item["location"], item["endpoint"], item["framework"])
        console.print(ep_table)

    if result["findings"]:
        f_table = Table(title="Findings (Static Patterns · Secrets · Supply Chain · CI/CD)", show_lines=False)
        f_table.add_column("Severity", width=10)
        f_table.add_column("Finding")
        f_table.add_column("CWE", width=10)
        f_table.add_column("Remediation")
        for f in result["findings"][:25]:
            sev = str(f.get("severity", "info")).upper()
            f_table.add_row(sev, str(f.get("title", "")), str(f.get("cwe_id") or "N/A"), str(f.get("remediation", "")))
        console.print(f_table)
    else:
        console.print("[green]No security findings detected.[/green]")


@click.command()
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["table", "json", "pdf", "md", "txt"]),
    default="table",
    help="Output format (offline, zero AI calls).",
)
@click.option(
    "--out",
    "-o",
    "output_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write the report to this file path (required or defaults to sentinel_repo_audit.pdf for --format pdf).",
)
@click.option("--max-items", default=100, show_default=True, type=click.IntRange(10, 500), help="Max items per group.")
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "none"]),
    default="none",
    show_default=True,
    help="Exit with code 1 if any finding meets or exceeds this severity (for CI gates).",
)
def main(path: str, output_format: str, output_file: str | None, max_items: int, fail_on: str) -> None:
    """Run an offline multi-language security audit on a local repository."""
    try:
        result = audit_repository(path, max_items_per_group=max_items)
    except ValueError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(2)

    scan_dict = repo_audit_to_scan_dict(result)

    if output_format == "table":
        _render_rich_summary(result)
    elif output_format == "json":
        payload = json.dumps(result, indent=2)
        if output_file:
            Path(output_file).write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote JSON audit report to {output_file}[/green]")
        else:
            click.echo(payload)
    elif output_format == "md":
        payload = render_markdown_report(scan_dict, scan_id=scan_dict["scan_id"])
        if output_file:
            Path(output_file).write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote Markdown audit report to {output_file}[/green]")
        else:
            click.echo(payload)
    elif output_format == "txt":
        payload = render_plain_txt_report(scan_dict, scan_id=scan_dict["scan_id"])
        if output_file:
            Path(output_file).write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote Plain Text audit report to {output_file}[/green]")
        else:
            click.echo(payload)
    elif output_format == "pdf":
        target_path = Path(output_file or "sentinel_repo_audit.pdf")
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(render_pdf_report(scan_dict, scan_id=scan_dict["scan_id"]))
        console.print(f"[green]Wrote offline PDF audit report to {target_path}[/green]")

    if _should_fail(result["severity_counts"], fail_on):
        sys.exit(1)


if __name__ == "__main__":
    main()
