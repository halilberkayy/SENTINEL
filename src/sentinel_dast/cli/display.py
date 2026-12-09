"""
Enterprise CLI display utilities for SENTINEL.

Restrained, high-signal terminal presentation (inspired by trivy / gh / semgrep):
  - Compact institutional header with live Ed25519 license tier badge
  - Dynamic registry-driven module catalog (all registered modules, grouped by tier)
  - Muted hairline tables (`box.SIMPLE_HEAD`) and strict semantic severity indicators
"""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from sentinel_dast._version import __version__
from sentinel_dast.core.scanner_engine import MODULE_REGISTRY
from sentinel_dast.core.security.licensing import (
    DEFENSIVE_MODULES,
    get_license_manager,
    get_module_tier,
)

console = Console()


def build_module_catalog() -> list[tuple[int, str, str]]:
    """Build deterministic numbered catalog of all registered modules (defensive first, then offensive)."""
    defensive = sorted(mid for mid in MODULE_REGISTRY if mid in DEFENSIVE_MODULES)
    offensive = sorted(mid for mid in MODULE_REGISTRY if mid not in DEFENSIVE_MODULES)
    ordered = defensive + offensive
    return [(idx, mid, get_module_tier(mid)) for idx, mid in enumerate(ordered, start=1)]


MODULE_MAP: dict[int, str] = {idx: mid for idx, mid, _ in build_module_catalog()}
ALL_MODULES: list[str] = list(MODULE_MAP.values())


def show_banner() -> None:
    """Display compact institutional CLI header with live license status."""
    st = get_license_manager().get_status()
    if st.get("licensed"):
        tier_label = str(st.get("tier") or "offensive").upper()
        holder = st.get("holder_name") or "Authorized"
        lic_text = f"[green]{tier_label}[/green] [dim]({holder})[/dim]"
    else:
        lic_text = "[yellow]DEFENSIVE-ONLY[/yellow] [dim](offensive modules locked)[/dim]"

    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold white")
    header.add_column(style="dim")
    header.add_row(f"SENTINEL [dim]v{__version__}[/dim]", "Scope-Locked Security Operations CLI")
    header.add_row("License", lic_text)
    header.add_row(
        "Registry",
        f"[white]{len(MODULE_REGISTRY)}[/white] modules [dim]({len(DEFENSIVE_MODULES)} defensive · {len(MODULE_REGISTRY) - len(DEFENSIVE_MODULES)} offensive)[/dim]",
    )

    console.print(Panel(header, border_style="bright_black", box=box.ROUNDED, padding=(0, 2)))


def show_ethical_warning() -> None:
    """Display concise authorization notice."""
    console.print(
        "[dim]Authorization required:[/dim] Run assessments only against systems you own or have explicit written scope to test."
    )


def show_module_menu() -> list[str]:
    """Display dynamic registry-driven module selection table and return selected module IDs."""
    from rich.prompt import Prompt

    catalog = build_module_catalog()
    is_licensed = bool(get_license_manager().get_status().get("licensed"))

    table = Table(
        title="Assessment Modules",
        title_style="bold white",
        box=box.SIMPLE_HEAD,
        border_style="bright_black",
        header_style="bold dim",
        show_edge=False,
    )
    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("Module ID", style="white", width=28)
    table.add_column("Tier", width=16)
    table.add_column("Access", width=14)

    for idx, mid, tier in catalog:
        if tier == "defensive":
            tier_cell = "[cyan]Defensive[/cyan]"
            access_cell = "[green]Available[/green]"
        else:
            tier_cell = "[red]Licensed[/red]"
            access_cell = "[green]Active[/green]" if is_licensed else "[dim]License Required[/dim]"
        table.add_row(str(idx), mid, tier_cell, access_cell)

    console.print(table)
    console.print(
        "[dim]Enter numbers (e.g. 1,2,5), [white]defensive[/white] for all free modules, "
        "or [white]all[/white] for every registered module.[/dim]"
    )

    while True:
        default_choice = "all" if is_licensed else "defensive"
        choice = Prompt.ask("Select modules", default=default_choice).strip().lower()

        if choice in {"all", "99"}:
            return list(ALL_MODULES)
        if choice == "defensive":
            return [mid for _, mid, tier in catalog if tier == "defensive"]

        try:
            indices = [int(x.strip()) for x in choice.split(",") if x.strip()]
            selected = [MODULE_MAP[i] for i in indices if i in MODULE_MAP]
            if len(selected) == len(indices) and selected:
                return selected
        except ValueError:
            pass

        console.print("[red]Invalid selection.[/red] Provide comma-separated numbers, 'defensive', or 'all'.")


def show_scan_info(url: str, modules: list[str], output_format: str) -> None:
    """Display compact scan configuration summary."""
    console.print(Rule(style="bright_black"))
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", width=14)
    grid.add_column(style="white")
    grid.add_row("Target", url)
    grid.add_row(
        "Modules", f"{len(modules)} selected [dim]({', '.join(modules[:6])}{'…' if len(modules) > 6 else ''})[/dim]"
    )
    grid.add_row("Report Format", output_format.upper())
    console.print(grid)
    console.print(Rule(style="bright_black"))


def show_scan_results(results: list[Any], summary: dict[str, Any]) -> None:
    """Display restrained enterprise assessment summary and per-module breakdown."""
    console.print()
    console.print(Rule("[bold white]Assessment Summary[/bold white]", style="bright_black"))

    vuln_counts = summary.get("vulnerability_counts", {})
    crit = vuln_counts.get("critical", 0)
    high = vuln_counts.get("high", 0)
    med = vuln_counts.get("medium", 0)
    low = vuln_counts.get("low", 0)
    ok_mods = summary.get("successful_modules", 0)
    err_mods = summary.get("error_modules", 0)

    kpi = Table(box=box.SIMPLE_HEAD, show_edge=False, border_style="bright_black", header_style="dim")
    kpi.add_column("Critical", justify="right", style="bold red" if crit else "dim")
    kpi.add_column("High", justify="right", style="bold dark_orange" if high else "dim")
    kpi.add_column("Medium", justify="right", style="bold yellow" if med else "dim")
    kpi.add_column("Low", justify="right", style="green" if low else "dim")
    kpi.add_column("Modules OK", justify="right", style="white")
    kpi.add_column("Errors", justify="right", style="red" if err_mods else "dim")
    kpi.add_row(str(crit), str(high), str(med), str(low), str(ok_mods), str(err_mods))
    console.print(kpi)

    if not results:
        return

    chain_results = [r for r in results if r.module_name == "ChainAnalyzer"]
    standard_results = [r for r in results if r.module_name != "ChainAnalyzer"]

    results_table = Table(
        box=box.SIMPLE_HEAD,
        border_style="bright_black",
        header_style="bold dim",
        show_edge=False,
    )
    results_table.add_column("Module", style="white", width=26)
    results_table.add_column("Status", width=14)
    results_table.add_column("Risk", width=12)
    results_table.add_column("Findings", justify="right", width=10)
    results_table.add_column("Duration", justify="right", style="dim", width=10)

    risk_styles = {
        "critical": "bold red",
        "high": "dark_orange",
        "medium": "yellow",
        "low": "green",
        "info": "dim",
    }

    for result in standard_results:
        status_val = result.status
        risk_level = (result.risk_level or "info").lower()
        vuln_count = len(result.vulnerabilities)
        duration = f"{result.duration:.2f}s"

        if status_val in {"Vulnerable", "Error", "Blocked"}:
            status_styled = f"[red]{status_val}[/red]"
        elif status_val == "Skipped":
            status_styled = f"[dim]{status_val}[/dim]"
        else:
            status_styled = f"[green]{status_val}[/green]"

        r_style = risk_styles.get(risk_level, "dim")
        results_table.add_row(
            result.module_name,
            status_styled,
            f"[{r_style}]{risk_level.upper()}[/{r_style}]",
            str(vuln_count),
            duration,
        )

    console.print(results_table)

    for chain_res in chain_results:
        if chain_res.vulnerabilities:
            chain_text = Text()
            for idx, vuln in enumerate(chain_res.vulnerabilities, 1):
                chain_text.append(f"{idx}. [{str(vuln.get('severity', '')).upper()}] ", style="bold red")
                chain_text.append(f"{vuln.get('title')}\n", style="bold white")
                if vuln.get("description"):
                    chain_text.append(f"   {vuln.get('description')}\n", style="dim")
            console.print(
                Panel(
                    chain_text,
                    title="[bold red]Correlated Attack Paths[/bold red]",
                    border_style="red",
                    box=box.ROUNDED,
                )
            )
