"""
`sentinel-program` — bug bounty program scope management.

The command set mirrors how a bounty engagement actually runs:

    sentinel-program add optus --name "Optus Managed Bug Bounty" \\
        --domain optus.com.au --wildcard "*.optus.com.au" \\
        --exclude status.optus.com.au --reward 150-5000 --platform bugcrowd

    sentinel-program list                       # what is configured
    sentinel-program show optus                 # scope + exclusions + headers
    sentinel-program check optus https://app.optus.com.au/login
    sentinel-program scan optus                 # run the bounty profile inside scope

`check` and `scan` refuse out-of-scope targets *before* a request is sent, which
is the point of keeping the scope in a file.
"""

from __future__ import annotations

import asyncio
import sys

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_dast.core.programs import ProgramError, ProgramStore, program_from_dict

console = Console()


def _parse_reward(value: str | None) -> tuple[float, float]:
    if not value:
        return 0.0, 0.0
    if "-" in value:
        low, _, high = value.partition("-")
    else:
        low, high = value, value
    try:
        return float(low.strip() or 0), float(high.strip() or 0)
    except ValueError as exc:
        raise click.BadParameter("reward must look like 150-5000") from exc


@click.group()
def program_cli():
    """Bug bounty program scope: add, inspect, check and scan."""
    pass


@program_cli.command("add")
@click.argument("program_id")
@click.option("--name", "-n", required=True, help="Program name as shown on the platform")
@click.option("--domain", "-d", "domains", multiple=True, required=True, help="In-scope domain. Repeatable.")
@click.option("--wildcard", "-w", "wildcards", multiple=True, help='Wildcard scope, e.g. "*.example.com". Repeatable.')
@click.option("--url", "-u", "urls", multiple=True, help="In-scope URL. Repeatable.")
@click.option("--ip", "ips", multiple=True, help="In-scope IP. Repeatable.")
@click.option("--exclude", "-x", "exclusions", multiple=True, help="Excluded host or wildcard. Repeatable.")
@click.option("--reward", "-r", default=None, help="Reward range, e.g. 150-5000")
@click.option("--currency", default="USD", show_default=True)
@click.option("--platform", default="unknown", help="bugcrowd, hackerone, intigriti, yeswehack, self-hosted")
@click.option("--header", "headers", multiple=True, help="Required header name:value. Repeatable.")
@click.option("--notes", default="", help="Free-form notes")
@click.option("--force", is_flag=True, help="Overwrite an existing program with this id")
def program_add(
    program_id, name, domains, wildcards, urls, ips, exclusions, reward, currency, platform, headers, notes, force
):
    """Create or replace a program scope file."""
    store = ProgramStore()
    if store.path_for(program_id).is_file() and not force:
        console.print(f"[red]Program '{program_id}' already exists. Pass --force to replace it.[/red]")
        sys.exit(1)

    reward_min, reward_max = _parse_reward(reward)
    parsed_headers: dict[str, str] = {}
    for item in headers:
        key, _, value = item.partition(":")
        if key.strip():
            parsed_headers[key.strip()] = value.strip()

    try:
        program = program_from_dict(
            {
                "id": program_id,
                "name": name,
                "platform": platform,
                "reward": {"min": reward_min, "max": reward_max, "currency": currency},
                "scope": {"domains": list(domains), "wildcards": list(wildcards), "urls": list(urls), "ips": list(ips)},
                "exclusions": list(exclusions),
                "required_headers": parsed_headers,
                "notes": notes,
            }
        )
        path = store.save(program)
    except ProgramError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    console.print(
        Panel(
            f"[green]Saved[/green] {program.name}\n"
            f"[cyan]Scope:[/cyan] {len(program.scope.domains)} domain(s), {len(program.scope.wildcards)} wildcard(s)\n"
            f"[cyan]Exclusions:[/cyan] {len(program.exclusions)}\n"
            f"[cyan]File:[/cyan] {path}",
            title="PROGRAM",
            border_style="green",
        )
    )


@program_cli.command("list")
def program_list():
    """List configured programs."""
    programs = ProgramStore().load_all()
    if not programs:
        console.print("[yellow]No programs yet. Add one with: sentinel-program add ...[/yellow]")
        return

    table = Table(title="Bug Bounty Programs")
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="white")
    table.add_column("Platform", style="dim")
    table.add_column("Scope", justify="right")
    table.add_column("Excluded", justify="right")
    table.add_column("Reward", justify="right")

    for program in programs:
        scope_count = len(program.scope.domains) + len(program.scope.wildcards) + len(program.scope.urls)
        reward = f"{program.reward_min:g}-{program.reward_max:g} {program.currency}" if program.reward_max else "—"
        table.add_row(
            program.id, program.name, program.platform, str(scope_count), str(len(program.exclusions)), reward
        )
    console.print(table)


@program_cli.command("show")
@click.argument("program_id")
def program_show(program_id):
    """Show one program's scope, exclusions and required headers."""
    try:
        program = ProgramStore().load(program_id)
    except ProgramError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    lines = [
        f"[cyan]Name:[/cyan] {program.name}",
        f"[cyan]Platform:[/cyan] {program.platform}",
        f"[cyan]Reward:[/cyan] {program.reward_min:g}-{program.reward_max:g} {program.currency}",
        "",
        "[bold]Domains[/bold]",
        *[f"  {item}" for item in program.scope.domains or ["(none)"]],
        "[bold]Wildcards[/bold]",
        *[f"  {item}" for item in program.scope.wildcards or ["(none)"]],
        "[bold]URLs[/bold]",
        *[f"  {item}" for item in program.scope.urls or ["(none)"]],
        "[bold]Exclusions[/bold]",
        *[f"  [red]{item}[/red]" for item in program.exclusions or ["(none)"]],
    ]
    if program.required_headers:
        lines += ["[bold]Required headers[/bold]", *[f"  {k}: {v}" for k, v in program.required_headers.items()]]
    if program.notes:
        lines += ["", f"[dim]{program.notes}[/dim]"]

    console.print(Panel("\n".join(lines), title=program.id, border_style="cyan"))


@program_cli.command("check")
@click.argument("program_id")
@click.argument("target")
def program_check(program_id, target):
    """Say whether a URL or host is in scope, and why."""
    try:
        program = ProgramStore().load(program_id)
    except ProgramError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    allowed, reason = program.allows(target)
    style = "green" if allowed else "red"
    console.print(f"[{style}]{'IN SCOPE' if allowed else 'OUT OF SCOPE'}[/{style}] {target}\n[dim]{reason}[/dim]")
    sys.exit(0 if allowed else 1)


@program_cli.command("scan")
@click.argument("program_id")
@click.argument("target", required=False)
@click.option(
    "--profile", "-p", default="bounty", show_default=True, help="bounty | injection | recon | api | config | all"
)
@click.option("--crawl/--no-crawl", default=True, show_default=True)
@click.option("--output", "-o", type=click.Choice(["txt", "json", "html", "md", "sarif"]), default="json")
@click.option("--out-file", type=click.Path(dir_okay=False, writable=True), default=None)
def program_scan(program_id, target, profile, crawl, output, out_file):
    """
    Run a scan inside the program scope.

    TARGET defaults to the first in-scope URL host. The license is enforced by the
    engine, and any finding outside the program scope is dropped before output.
    """
    store = ProgramStore()
    try:
        program = store.load(program_id)
    except ProgramError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    if target is None:
        host = next(iter(program.scope.urls or program.scope.domains or program.scope.wildcards), None)
        if not host:
            console.print("[red]Program has no host to scan; pass TARGET explicitly.[/red]")
            sys.exit(1)
        target = host if host.startswith("http") else f"https://{host.lstrip('*.')}"

    allowed, reason = program.allows(target)
    if not allowed:
        console.print(f"[red]Refusing to scan: {reason}[/red]")
        sys.exit(2)

    from sentinel_dast.core.config import Config
    from sentinel_dast.core.scan_templates import PROFILES
    from sentinel_dast.core.scanner_engine import MODULE_REGISTRY, ScannerEngine

    if profile == "all":
        modules = list(MODULE_REGISTRY)
    else:
        modules = list(PROFILES.get(profile, PROFILES["bounty"]))

    console.print(
        Panel(
            f"[cyan]Program:[/cyan] {program.name}\n"
            f"[cyan]Target:[/cyan] {target} [dim]({reason})[/dim]\n"
            f"[cyan]Profile:[/cyan] {profile} ({len(modules)} modules)\n"
            f"[cyan]Required headers:[/cyan] {', '.join(program.required_headers) or 'none'}",
            title="SCOPE-LOCKED SCAN",
            border_style="cyan",
        )
    )

    engine = ScannerEngine(Config(), auth_headers=program.required_headers or None)
    engine.scope_domains = program.scope_domains_for_scanner()
    # Exclusions must stop traffic, not only findings: every request and
    # redirect hop is re-checked against the program before it is sent.
    engine.scope_filter = lambda host: program.allows(host)[0]

    try:
        results = asyncio.run(engine.scan_target(target, modules, crawl=crawl))
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        console.print(f"[red]Scan failed: {exc}[/red]")
        sys.exit(1)

    kept = 0
    dropped = 0
    for result in results:
        in_scope: list[dict] = []
        for finding in result.vulnerabilities:
            url = str((finding.get("evidence") or {}).get("url") or (finding.get("evidence") or {}).get("host") or "")
            if not url:
                in_scope.append(finding)
                continue
            if program.allows(url)[0]:
                in_scope.append(finding)
            else:
                dropped += 1
        kept += len(in_scope)
        result.vulnerabilities = in_scope

    summary = engine.get_scan_summary()
    console.print(
        Panel(
            f"[cyan]Findings:[/cyan] {kept} in scope"
            + (f" [dim]({dropped} dropped as out of scope)[/dim]" if dropped else "")
            + f"\n[cyan]Modules:[/cyan] {summary.get('total_modules', 0)}"
            + f"\n[cyan]Severity:[/cyan] {summary.get('vulnerability_counts', {})}",
            title="RESULT",
            border_style="green",
        )
    )

    content = engine.export_results(output)
    if out_file:
        from pathlib import Path

        path = Path(out_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        console.print(f"Report: {path}")
    else:
        console.print(f"[dim]Run again with --out-file to save the {output} report.[/dim]")


@program_cli.command("remove")
@click.argument("program_id")
@click.option("--yes", is_flag=True, help="Skip confirmation")
def program_remove(program_id, yes):
    """Delete a program file."""
    if not yes and not click.confirm(f"Delete program '{program_id}'?"):
        return
    if ProgramStore().delete(program_id):
        console.print(f"[green]Removed {program_id}[/green]")
    else:
        console.print(f"[yellow]No program named {program_id}[/yellow]")


__all__ = ["program_cli"]
