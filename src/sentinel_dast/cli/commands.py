"""
SENTINEL CLI commands.
Main entry point for the command-line vulnerability scanner.
"""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Confirm, Prompt

from sentinel_dast.core.config import Config
from sentinel_dast.core.exceptions import ConfigurationError, LicenseError

from .display import console, show_banner, show_ethical_warning, show_module_menu, show_scan_info, show_scan_results

__all__ = ["main"]


def write_ci_outputs(
    scanner: Any, summary: dict[str, Any], output: str, output_file: str | None, json_summary: str | None
) -> None:
    """Write the machine-readable files CI reads. A failure here fails the run: a gate must not pass on a missing file."""
    if output_file:
        path = Path(output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        if output == "pdf":
            from sentinel_dast.reporting.offline_report import render_pdf_report

            raw_json = json.loads(scanner.export_results("json"))
            path.write_bytes(render_pdf_report(raw_json))
        else:
            path.write_text(scanner.export_results(output), encoding="utf-8")
    if json_summary:
        path = Path(json_summary)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "target": summary.get("target"),
            "total_modules": summary.get("total_modules", 0),
            "total_vulnerabilities": summary.get("total_vulnerabilities", 0),
            "severity_counts": summary.get("vulnerability_counts", {}),
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _parse_pairs(values: tuple[str, ...]) -> dict[str, str]:
    """Parse repeated ``name=value`` / ``name:value`` CLI options."""
    parsed: dict[str, str] = {}
    for item in values:
        separator = "=" if "=" in item else ":"
        name, _, value = item.partition(separator)
        if name.strip() and value.strip():
            parsed[name.strip()] = value.strip()
    return parsed


def validate_url(url: str) -> bool:
    """Validate and sanitize the input URL."""
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


@click.command()
@click.option("--url", "-u", help="Target URL to scan")
@click.option("--modules", "-m", help="Comma-separated module ids. Overrides --profile.")
@click.option(
    "--profile",
    type=click.Choice(["bounty", "bounty_full", "recon", "api", "config", "injection"]),
    default=None,
    help="Module preset. Default when not interactive: bounty.",
)
@click.option(
    "--scope",
    multiple=True,
    help="Extra domain the scan may touch, besides the target host. Repeatable.",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["txt", "json", "html", "md", "pdf", "sarif"]),
    default="txt",
    help="Report output format (offline, no AI)",
)
@click.option(
    "--output-file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Also write the report in --output format to this path (used by the GitHub Action).",
)
@click.option(
    "--json-summary",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write severity counts and totals as JSON to this path, for CI gates.",
)
@click.option("--rate-limit", type=click.FloatRange(0.1, 100), default=None, help="Requests per second (0.1-100).")
@click.option("--config", "-c", help="Path to configuration file")
@click.option(
    "--license-key", envvar="SENTINEL_LICENSE_KEY", default=None, help="Offensive license token for active modules"
)
@click.option(
    "--license-file",
    type=click.Path(dir_okay=False, exists=True),
    default=None,
    help="Path to offensive license file (.lic)",
)
@click.option(
    "--cookie",
    "cookies",
    multiple=True,
    help="Authenticated scan: cookie name=value. Repeatable.",
)
@click.option("--bearer", default=None, help="Authenticated scan: bearer token value.")
@click.option("--header", "extra_headers", multiple=True, help="Extra request header name:value. Repeatable.")
@click.option("--login-url", default=None, help="Authenticated scan: HTML login page to sign in through first.")
@click.option(
    "--login-field",
    "login_fields",
    multiple=True,
    help="Login form field name=value (name=env:VAR reads the value from the environment). Repeatable.",
)
@click.option(
    "--login-check",
    default=None,
    help="Text that only appears when signed in (e.g. 'Sign out'). Without it the login must set a cookie.",
)
@click.option("--alt-cookie", "alt_cookies", multiple=True, help="Second account for bola_scanner: cookie name=value.")
@click.option("--alt-bearer", default=None, help="Second account for bola_scanner: bearer token.")
@click.option("--alt-header", "alt_headers", multiple=True, help="Second account for bola_scanner: header name:value.")
@click.option(
    "--alt-login-field",
    "alt_login_fields",
    multiple=True,
    help="Second account: login form field name=value (env:VAR allowed), posted to --login-url.",
)
@click.option("--alt-login-check", default=None, help="Text only the second account sees when signed in.")
@click.option(
    "--proxy",
    default=None,
    help="Send every request through this HTTP proxy, e.g. http://127.0.0.1:8080 for Burp Suite or Caido.",
)
@click.option(
    "--insecure",
    is_flag=True,
    default=False,
    help="Skip TLS certificate checks (needed when the proxy re-signs HTTPS and its CA is not trusted).",
)
@click.option(
    "--import",
    "import_files",
    multiple=True,
    type=click.Path(dir_okay=False, exists=True),
    help="Seed the surface from an OpenAPI/Swagger (JSON/YAML), HAR or Burp XML file. Repeatable.",
)
@click.option("--no-crawl", is_flag=True, default=False, help="Map only the given URL, do not follow same-host links.")
@click.option("--interactive/--no-interactive", "-i", default=True, help="Run in interactive mode")
@click.option("--fast/--no-fast", help="Fast scan mode (reduced payloads)")
@click.option("--verbose/--no-verbose", "-v", help="Verbose output")
def main(
    url: str | None,
    modules: str | None,
    profile: str | None,
    scope: tuple[str, ...],
    output: str,
    output_file: str | None,
    json_summary: str | None,
    rate_limit: float | None,
    config: str | None,
    license_key: str | None,
    license_file: str | None,
    cookies: tuple[str, ...],
    bearer: str | None,
    extra_headers: tuple[str, ...],
    login_url: str | None,
    login_fields: tuple[str, ...],
    login_check: str | None,
    alt_cookies: tuple[str, ...],
    alt_bearer: str | None,
    alt_headers: tuple[str, ...],
    alt_login_fields: tuple[str, ...],
    alt_login_check: str | None,
    proxy: str | None,
    insecure: bool,
    import_files: tuple[str, ...],
    no_crawl: bool,
    interactive: bool,
    fast: bool,
    verbose: bool,
) -> None:
    """SENTINEL. Authorized web assessment. Requests stay on the target host unless --scope says otherwise."""
    try:
        if interactive:
            console.clear()
            show_banner()
            show_ethical_warning()
            if not Confirm.ask("\n[yellow]Do you have authorization to scan this target?[/yellow]"):
                console.print("[red]Exiting...[/red]")
                sys.exit(0)
        else:
            console.print("Authorized testing only. Off-scope hosts are not requested.")

        # Load configuration
        try:
            config_obj = Config(config)
        except ConfigurationError as e:
            console.print(Panel(f"[bold red]Configuration error: {e}[/bold red]", border_style="red"))
            sys.exit(1)
        if rate_limit is not None:
            config_obj.network.rate_limit = rate_limit
        if proxy:
            parsed_proxy = urlparse(proxy)
            if parsed_proxy.scheme not in ("http", "https") or not parsed_proxy.hostname:
                console.print(Panel("[bold red]--proxy must be an http:// or https:// URL[/bold red]"))
                sys.exit(1)
            config_obj.network.proxy = proxy
        if insecure:
            config_obj.network.verify_ssl = False

        # Import here to avoid circular imports and enable lazy loading
        from sentinel_dast.core.scanner_engine import ScannerEngine

        # Performance health check
        dummy_scanner = ScannerEngine(config_obj)
        health = asyncio.run(dummy_scanner.diagnostic_check())
        if health["status"] != "healthy":
            console.print(f"[bold yellow]Diagnostic Warning:[/bold yellow] {', '.join(health['issues'])}")
            if health["status"] == "critical":
                console.print("[bold red]Critical system issues detected. Exiting.[/bold red]")
                sys.exit(1)

        # URL handling
        if not url:
            if interactive:
                console.print("\n[bold cyan]Enter your target URL for security assessment[/bold cyan]")
                url = Prompt.ask("Target URL")
            else:
                console.print(Panel("[bold red]Error: URL is required[/bold red]", border_style="red"))
                sys.exit(1)

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        if not validate_url(url):
            console.print(Panel("[bold red]Error: Invalid URL format[/bold red]", border_style="red"))
            sys.exit(1)

        if modules:
            selected_modules = [m.strip() for m in modules.split(",") if m.strip()]
        elif profile or not interactive:
            from sentinel_dast.core.scan_templates import PROFILES

            selected_modules = list(PROFILES[profile or "bounty"])
        else:
            selected_modules = show_module_menu()

        # Show scan configuration
        show_scan_info(url, selected_modules, output)

        # Initialize scanner
        try:
            from sentinel_dast.core.security.licensing import LicenseManager

            lic_manager = LicenseManager(license_token=license_key, license_file=license_file)
            headers = _parse_pairs(extra_headers)
            if bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            jar = _parse_pairs(cookies)
            scanner = ScannerEngine(config_obj, license_manager=lic_manager, auth_headers=headers, auth_cookies=jar)
            scanner.scope_domains = list(scope)
            if login_url:
                from sentinel_dast.core.login import FormLogin, parse_login_fields

                scanner.form_login = FormLogin(
                    url=login_url, fields=parse_login_fields(login_fields), success_text=login_check
                )
                if alt_login_fields:
                    scanner.alt_login = FormLogin(
                        url=login_url, fields=parse_login_fields(alt_login_fields), success_text=alt_login_check
                    )
            elif alt_login_fields:
                raise ValueError("--alt-login-field needs --login-url")
            scanner.alt_auth_headers = _parse_pairs(alt_headers)
            if alt_bearer:
                scanner.alt_auth_headers["Authorization"] = f"Bearer {alt_bearer}"
            scanner.alt_auth_cookies = _parse_pairs(alt_cookies)
            scanner.import_files = list(import_files)
        except Exception as e:
            console.print(Panel(f"[bold red]Failed to initialize scanner: {e}[/bold red]", border_style="red"))
            sys.exit(1)

        # Run scan
        console.print("\n[bold green]Starting Vulnerability Scan...[/bold green]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ):
            try:
                results = asyncio.run(scanner.scan_target(url, selected_modules, crawl=not no_crawl))
                summary = scanner.get_scan_summary()
                show_scan_results(results, summary)
                write_ci_outputs(scanner, summary, output, output_file, json_summary)
                from sentinel_dast.core.siem import export_findings

                siem_status = asyncio.run(export_findings(results, url))
                for sink, outcome in siem_status.items():
                    console.print(f"[cyan]SIEM {sink}:[/cyan] {outcome}")

                # Generate reports
                console.print("\n[bold cyan]Generating comprehensive security reports...[/bold cyan]")

                try:
                    scanner.target_url = url
                    report_files = scanner.generate_comprehensive_report()

                    console.print(
                        Panel(
                            f"[bold green]Scan completed successfully![/bold green]\n"
                            f"[cyan]Total modules scanned:[/cyan] [white]{summary.get('total_modules', 0)}[/white]\n"
                            f"[cyan]Total vulnerabilities found:[/cyan] [white]{summary.get('total_vulnerabilities', 0)}[/white]\n"
                            f"[cyan]Scan duration:[/cyan] [white]{summary.get('scan_duration', 0):.2f} seconds[/white]\n\n"
                            f"[cyan]Generated Reports:[/cyan]\n"
                            f"   JSON Report: {report_files.get('json', 'N/A')}\n"
                            f"   Text Report: {report_files.get('txt', 'N/A')}\n"
                            f"   HTML Report: {report_files.get('html', 'N/A')}\n"
                            f"   Executive Summary: {report_files.get('executive', 'N/A')}\n"
                            f"   Technical Report: {report_files.get('technical', 'N/A')}\n"
                            f"   Remediation Guide: {report_files.get('remediation', 'N/A')}\n\n"
                            f"[cyan]All reports saved to:[/cyan] [yellow]output/reports/[/yellow]",
                            title="[bold green]SUCCESS[/bold green]",
                            border_style="green",
                        )
                    )

                except Exception as e:
                    console.print(
                        Panel(
                            f"[bold yellow]Comprehensive report generation failed: {e!s}[/bold yellow]\n"
                            f"[green]Falling back to basic report...[/green]",
                            title="[bold yellow]WARNING[/bold yellow]",
                            border_style="yellow",
                        )
                    )

                    try:
                        export_data = scanner.export_results(output)
                        output_dir = Path("output/reports")
                        output_dir.mkdir(parents=True, exist_ok=True)

                        timestamp = summary.get("start_time", "").replace(":", "-").split(".")[0]
                        filename = f"scan_report_{timestamp}.{output}"
                        output_path = output_dir / filename

                        with open(output_path, "w", encoding="utf-8") as f:
                            f.write(export_data)

                        console.print(
                            Panel(
                                f"[bold green]Basic report saved successfully![/bold green]\n"
                                f"[cyan]Report saved to:[/cyan] [yellow]{output_path}[/yellow]",
                                title="[bold green]SUCCESS[/bold green]",
                                border_style="green",
                            )
                        )

                    except Exception as fallback_error:
                        console.print(
                            Panel(
                                f"[bold red]Basic report generation also failed: {fallback_error!s}[/bold red]",
                                title="[bold red]ERROR[/bold red]",
                                border_style="red",
                            )
                        )

            except LicenseError as e:
                console.print(
                    Panel(
                        f"[bold red]{e.message}[/bold red]\n\n"
                        "[yellow]Active/offensive modules require a signed license issued to an authorized cybersecurity professional.[/yellow]\n"
                        "[cyan]Defensive/Blue Team profiles (--profile bounty|recon|config) work without a license.[/cyan]\n"
                        "[cyan]Activate a license with:[/cyan] sentinel-license activate <TOKEN>",
                        title="[bold red]OFFENSIVE LICENSE REQUIRED[/bold red]",
                        border_style="red",
                    )
                )
                sys.exit(2)
            except Exception as e:
                console.print(
                    Panel(
                        f"[bold red]Scan failed: {e!s}[/bold red]",
                        title="[bold red]ERROR[/bold red]",
                        border_style="red",
                    )
                )
                sys.exit(1)

    except KeyboardInterrupt:
        console.print(
            Panel(
                "[bold yellow]Scan interrupted by user[/bold yellow]",
                title="[bold yellow]INTERRUPTED[/bold yellow]",
                border_style="yellow",
            )
        )
        sys.exit(1)
    except Exception as e:
        console.print(
            Panel(
                f"[bold red]An unexpected error occurred: {e!s}[/bold red]",
                title="[bold red]ERROR[/bold red]",
                border_style="red",
            )
        )
        sys.exit(1)
