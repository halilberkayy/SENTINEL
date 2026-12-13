"""SENTINEL Purple Team loop CLI (`sentinel-purple`).

Feed it a SENTINEL scan export and the target's access log for the same window:

    sentinel-purple --scan output/scan.json --log /var/log/nginx/access.log
    sentinel-purple --scan scan.json --log access.log --markdown purple.md --fail-under 0.9

For every proven finding it reports whether the request carrying the winning
payload was flagged by the log analyzer, the generated Sigma rule and the
generated ModSecurity rule, and lists the attacks no detector saw.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from sentinel_dast.blueteam.purple_loop import evaluate_detection, format_markdown

console = Console()


def findings_from_scan(data: Any) -> list[dict[str, Any]]:
    """Accept a findings list, a ``{"results": [...]}`` scan export or a ``{"vulnerabilities": [...]}`` dict."""
    if isinstance(data, list):
        if all(isinstance(item, dict) and "vulnerabilities" in item for item in data):
            return [v for item in data for v in item.get("vulnerabilities") or [] if isinstance(v, dict)]
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("results"), list):
            return findings_from_scan(data["results"])
        if isinstance(data.get("vulnerabilities"), list):
            return [v for v in data["vulnerabilities"] if isinstance(v, dict)]
    raise click.ClickException("Unrecognised scan file: expected a findings list or a SENTINEL scan export.")


@click.command()
@click.option("--scan", "scan_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--log", "log_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "json_path", type=click.Path(dir_okay=False, path_type=Path), help="Write the full report.")
@click.option("--markdown", "md_path", type=click.Path(dir_okay=False, path_type=Path), help="Write a table.")
@click.option(
    "--fail-under",
    type=click.FloatRange(0.0, 1.0),
    default=None,
    help="Exit 1 if the share of observable proven attacks that were detected is below this.",
)
def main(
    scan_path: Path, log_path: Path, json_path: Path | None, md_path: Path | None, fail_under: float | None
) -> None:
    """Check whether the Blue Team detectors saw the attacks a scan proved."""
    try:
        data = json.loads(scan_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise click.ClickException(f"{scan_path} is not JSON: {exc}") from exc
    findings = findings_from_scan(data)
    report = evaluate_detection(findings, log_path.read_text(encoding="utf-8", errors="replace"))
    summary = report.summary()

    table = Table(title="Purple loop")
    for column in ("Finding", "Category", "Log analyzer", "Sigma", "ModSecurity"):
        table.add_column(column)
    for result in report.results:
        if not result.observable or not result.matched_requests:
            cells = ["n/a"] * 3
        else:
            cells = [
                "[green]yes[/]" if getattr(result, layer) else "[red]no[/]"
                for layer in ("log_analyzer", "sigma", "modsecurity")
            ]
        table.add_row(result.finding[:70], result.category or "-", *cells)
    console.print(table)
    rate = summary["detection_rate"]
    console.print(
        f"Detected {summary['detected']} of {summary['observable']} observable proven attacks"
        + (f" ({rate:.0%})" if rate is not None else "")
        + f"; {summary['not_observable']} not observable, {summary['no_log_match']} not found in the log."
    )

    if json_path:
        json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if md_path:
        md_path.write_text(format_markdown(report) + "\n", encoding="utf-8")

    if fail_under is not None and (rate if rate is not None else 1.0) < fail_under:
        console.print(f"[red]Detection rate {rate:.0%} is below {fail_under:.0%}.[/]")
        sys.exit(1)


if __name__ == "__main__":
    main()
