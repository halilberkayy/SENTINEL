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
            f"[cyan]Required headers:[/cyan] {', '.join(program.required_headers) or 'none'}\n"
            f"[cyan]Program rate limit:[/cyan] {f'{program.rate_limit:g} req/s' if program.rate_limit else 'none stated'}",
            title="SCOPE-LOCKED SCAN",
            border_style="cyan",
        )
    )

    config = Config()
    if program.rate_limit:
        # The program's ceiling wins over a faster default (0 means unlimited),
        # never the other way.
        current = config.network.rate_limit
        config.network.rate_limit = program.rate_limit if current <= 0 else min(current, program.rate_limit)
    engine = ScannerEngine(config, auth_headers=program.required_headers or None)
    engine.scope_domains = program.scope_domains_for_scanner()
    # Exclusions must stop traffic, not only findings: every request and
    # redirect hop is re-checked against the program before it is sent.
    engine.scope_filter = lambda host: program.allows(host)[0]
    if program.excluded_ranges():
        engine.address_filter = program.address_allowed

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


@program_cli.command("import-scope")
@click.option("--id", "program_id", required=True, help="Program id for config/programs/<id>.yml")
@click.option("--name", default=None, help="Program name (defaults to the id)")
@click.option(
    "--platform",
    type=click.Choice(["hackerone", "bugcrowd", "intigriti", "yeswehack", "self-hosted", "unknown"]),
    default="hackerone",
    show_default=True,
)
@click.option("--handle", default=None, help="HackerOne program handle: fetch the scope from the Hacker API.")
@click.option(
    "--intigriti",
    "intigriti_program",
    default=None,
    help="Intigriti program handle or id: fetch the scope from the Researcher API (INTIGRITI_API_TOKEN).",
)
@click.option(
    "--bugcrowd",
    "bugcrowd_engagement",
    default=None,
    help="Bugcrowd engagement code, name or id: fetch the scope from the Hacker API (BUGCROWD_API_TOKEN).",
)
@click.option(
    "--bugcrowd-region",
    type=click.Choice(["us", "eu"]),
    default="us",
    show_default=True,
    help="Bugcrowd platform the token was created on.",
)
@click.option(
    "--file",
    "scope_file",
    type=click.Path(dir_okay=False, exists=True),
    default=None,
    help="HackerOne scope CSV, or a text list (one target per line, '-' for exclusions).",
)
@click.option("--url", "program_url", default="", help="Program page URL")
@click.option("--force", is_flag=True, help="Overwrite an existing program with this id")
@click.option(
    "--brief",
    type=click.Path(exists=True, dir_okay=False),
    help="Program brief or policy text; its rate limit and required X- headers are read.",
)
@click.option(
    "--allow-unrepresented-exclusions",
    is_flag=True,
    help="Import even when some out-of-scope assets (CIDR ranges, non-host ids) cannot be enforced.",
)
def program_import_scope(
    program_id: str,
    name: str | None,
    platform: str,
    handle: str | None,
    intigriti_program: str | None,
    bugcrowd_engagement: str | None,
    bugcrowd_region: str,
    scope_file: str | None,
    program_url: str,
    force: bool,
    allow_unrepresented_exclusions: bool,
    brief: str | None,
) -> None:
    """Create a program from the platform's scope instead of typing it in.

    The HackerOne API reads HACKERONE_API_USERNAME and HACKERONE_API_TOKEN from the environment;
    the Intigriti Researcher API reads INTIGRITI_API_TOKEN; the Bugcrowd Hacker API reads
    BUGCROWD_API_TOKEN (as copied from the API credentials page, scope read:engagement_list).
    """
    import os

    from sentinel_dast.core.scope_import import (
        ScopeImportError,
        assets_from_bugcrowd,
        assets_from_hackerone_csv,
        assets_from_hackerone_json,
        assets_from_intigriti,
        assets_from_text,
        fetch_bugcrowd_engagement,
        fetch_hackerone_scope,
        fetch_intigriti_program,
        notes_from_bugcrowd,
        program_from_import,
        rules_from_intigriti,
    )

    rules_text = ""
    platform_rules = None
    extra_notes: list[str] = []
    if sum(bool(x) for x in (handle, intigriti_program, bugcrowd_engagement, scope_file)) != 1:
        raise click.UsageError("Give exactly one of --handle, --intigriti, --bugcrowd or --file.")
    store = ProgramStore()
    if store.path_for(program_id).exists() and not force:
        raise click.UsageError(f"Program '{program_id}' exists; pass --force to overwrite it.")

    if handle:
        username = os.getenv("HACKERONE_API_USERNAME")
        token = os.getenv("HACKERONE_API_TOKEN")
        if not username or not token:
            raise click.UsageError("Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN to use --handle.")
        try:
            pages = asyncio.run(fetch_hackerone_scope(handle, username, token))
        except (PermissionError, LookupError, RuntimeError) as exc:
            console.print(f"[red]{exc}[/red]")
            sys.exit(1)
        assets = assets_from_hackerone_json(pages)
        program_url = program_url or f"https://hackerone.com/{handle}"
    elif intigriti_program:
        token = os.getenv("INTIGRITI_API_TOKEN")
        if not token:
            raise click.UsageError(
                "Set INTIGRITI_API_TOKEN (a Researcher API personal access token) to use --intigriti."
            )
        try:
            details = asyncio.run(fetch_intigriti_program(intigriti_program, token))
        except (PermissionError, LookupError, RuntimeError) as exc:
            console.print(f"[red]{exc}[/red]")
            sys.exit(1)
        assets = assets_from_intigriti(details)
        platform_rules, extra_notes = rules_from_intigriti(details)
        platform = "intigriti"
        name = name or str(details.get("name") or "") or None
        program_url = program_url or str((details.get("webLinks") or {}).get("detail") or "")
    elif bugcrowd_engagement:
        token = os.getenv("BUGCROWD_API_TOKEN")
        if not token:
            raise click.UsageError(
                "Set BUGCROWD_API_TOKEN (a Hacker API token with read:engagement_list) to use --bugcrowd."
            )
        try:
            engagement, bc_scope, bc_brief = asyncio.run(
                fetch_bugcrowd_engagement(bugcrowd_engagement, token, region=bugcrowd_region)
            )
            assets = assets_from_bugcrowd(bc_scope)
        except (PermissionError, LookupError, RuntimeError, ScopeImportError) as exc:
            console.print(f"[red]{exc}[/red]")
            sys.exit(1)
        extra_notes = notes_from_bugcrowd(engagement, bc_scope)
        rules_text = "\n".join(
            str(bc_brief.get(key) or "") for key in ("description", "targets_overview", "additional_information")
        )
        platform = "bugcrowd"
        name = name or str((engagement.get("attributes") or {}).get("name") or "") or None
    else:
        with open(str(scope_file), encoding="utf-8") as handle_file:
            text = handle_file.read()
        first_line = text.splitlines()[0].lower() if text.strip() else ""
        if "asset_type" in first_line:
            assets = assets_from_hackerone_csv(text)
        else:
            assets = assets_from_text(text)
            rules_text = text  # a pasted brief carries its rules next to the targets
    if brief:
        with open(str(brief), encoding="utf-8") as brief_file:
            rules_text += "\n" + brief_file.read(1_000_000)

    try:
        program = program_from_import(
            program_id,
            name or program_id,
            platform,
            assets,
            url=program_url,
            allow_unrepresented_exclusions=allow_unrepresented_exclusions,
            rules_text=rules_text,
            platform_rules=platform_rules,
            extra_notes=extra_notes,
        )
    except (ProgramError, ScopeImportError) as exc:
        console.print(f"[red]Imported scope is not usable: {exc}[/red]")
        sys.exit(1)
    path = store.save(program)
    console.print(f"[green]Saved {path}[/green]")
    console.print(program.describe())
    for line in program.notes.splitlines()[1:]:
        console.print(f"[yellow]{line}[/yellow]")


@program_cli.command("report")
@click.argument("program_id")
@click.option(
    "--scan", "scan_path", required=True, type=click.Path(exists=True, dir_okay=False), help="Scan JSON export"
)
@click.option(
    "--platform",
    type=click.Choice(["auto", "hackerone", "bugcrowd"]),
    default="auto",
    show_default=True,
    help="Draft layout; auto uses the program's platform.",
)
@click.option(
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="low",
    show_default=True,
)
@click.option("--out-dir", default=None, help="Where drafts go (default output/bounty/<program>/drafts)")
@click.option("--include-known", is_flag=True, help="Also draft findings already in the ledger.")
@click.option("--include-tentative", is_flag=True, help="Also draft tentative findings.")
def program_report(
    program_id: str,
    scan_path: str,
    platform: str,
    min_severity: str,
    out_dir: str | None,
    include_known: bool,
    include_tentative: bool,
) -> None:
    """Write HackerOne / Bugcrowd report drafts for new, in-scope findings of a scan."""
    import json
    from pathlib import Path

    from sentinel_dast.reporting.bounty_report import (
        Ledger,
        finding_id,
        findings_with_module,
        render_draft,
        select_findings,
    )
    from sentinel_dast.utils.private_files import ensure_private_dir, write_private_text

    try:
        program = ProgramStore().load(program_id)
    except ProgramError as exc:
        raise click.ClickException(str(exc)) from exc
    with open(scan_path, encoding="utf-8") as handle:
        findings = findings_with_module(json.load(handle))
    layout = program.platform if platform == "auto" else platform
    ledger = Ledger(program.id)
    chosen, skipped = select_findings(
        findings,
        allows=program.allows,
        ledger=ledger,
        min_severity=min_severity,
        include_known=include_known,
        include_tentative=include_tentative,
    )
    target_dir = ensure_private_dir(Path(out_dir) if out_dir else ledger.directory / program.id / "drafts")
    table = Table(title=f"{program.name}: {len(chosen)} draft(s), {len(skipped)} skipped")
    for column in ("id", "severity", "title", "result"):
        table.add_column(column)
    for finding in chosen:
        key = finding_id(finding)
        path = target_dir / f"{key}.md"
        write_private_text(path, render_draft(finding, platform=layout, program_name=program.name))
        ledger.record(finding, "drafted")
        table.add_row(key, str(finding.get("severity", "")), str(finding.get("title", ""))[:60], str(path))
    for finding, reason in skipped:
        table.add_row(finding_id(finding), str(finding.get("severity", "")), str(finding.get("title", ""))[:60], reason)
    console.print(table)


@program_cli.command("mark")
@click.argument("program_id")
@click.argument("draft_id")
@click.option(
    "--status",
    required=True,
    type=click.Choice(["drafted", "submitted", "duplicate", "accepted", "informative", "not-applicable", "resolved"]),
)
@click.option("--link", default="", help="Report URL on the platform")
def program_mark(program_id: str, draft_id: str, status: str, link: str) -> None:
    """Record what happened to a draft (submitted, duplicate, accepted ...)."""
    from sentinel_dast.reporting.bounty_report import Ledger

    try:
        entry = Ledger(program_id.lower()).mark(draft_id, status, link)
    except KeyError as exc:
        raise click.ClickException(f"No draft {draft_id} in the {program_id} ledger.") from exc
    console.print(f"[green]{draft_id}[/green] {entry['title']}: {entry['status']}")


@program_cli.command("ledger")
@click.argument("program_id")
def program_ledger(program_id: str) -> None:
    """List every finding drafted for a program and its status."""
    from sentinel_dast.reporting.bounty_report import Ledger

    entries = Ledger(program_id.lower()).load()
    table = Table(title=f"{program_id}: {len(entries)} finding(s)")
    for column in ("id", "status", "severity", "title", "link"):
        table.add_column(column)
    for key, entry in sorted(entries.items(), key=lambda item: item[1].get("first_seen", "")):
        table.add_row(
            key, entry.get("status", ""), entry.get("severity", ""), entry.get("title", "")[:60], entry.get("link", "")
        )
    console.print(table)
