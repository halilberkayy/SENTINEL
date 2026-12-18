"""
SENTINEL operator license CLI (`sentinel-license`).

Administrators use `keygen`, `issue`, and `revoke` to record which operators are
authorized to run active testing modules, and against which domains.
Operators use `activate`, `verify`, and `status` to manage their local license.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.security.licensing import (
    DEFENSIVE_MODULES,
    OFFENSIVE_MODULES,
    LicenseManager,
    generate_keypair,
    issue_license,
    verify_license_token,
)

console = Console()

ISSUED_LEDGER_PATH = Path("config/issued_licenses.json")


def _record_issued_license(
    license_id: str,
    holder: str,
    email: str,
    org: str,
    tier: str,
    days: int,
    domains: list[str],
) -> None:
    """Append issued license metadata to local admin ledger (never stores private keys)."""
    ISSUED_LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    if ISSUED_LEDGER_PATH.is_file():
        with contextlib.suppress(OSError, json.JSONDecodeError):
            raw = json.loads(ISSUED_LEDGER_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                entries = raw
    entries.append(
        {
            "license_id": license_id,
            "holder_name": holder,
            "holder_email": email,
            "organization": org,
            "tier": tier,
            "days": days,
            "allowed_domains": domains,
            "issued_at": datetime.now(UTC).isoformat(),
        }
    )
    ISSUED_LEDGER_PATH.write_text(json.dumps(entries, indent=2), encoding="utf-8")


@click.group()
def license_cli() -> None:
    """Manage SENTINEL offensive assessment licenses (Ed25519)."""


@license_cli.command("admin-init")
@click.option("--holder", default="SENTINEL Admin", help="Admin display name")
@click.option("--email", default="admin@sentinel.local", help="Admin email address")
@click.option("--org", default="SENTINEL Administration", help="Organization name")
@click.option("--days", default=3650, type=int, help="Admin license validity in days (default: 10 years)")
def admin_init_cmd(holder: str, email: str, org: str, days: int) -> None:
    """One-step admin setup: generate Ed25519 keypair (if missing) and activate an admin license (tier `enterprise`, no domain restriction) locally."""
    priv_path = Path("config/license_private.pem")
    pub_path = Path("config/license_public.pem")

    if not priv_path.is_file() or not pub_path.is_file():
        priv_pem, pub_pem = generate_keypair()
        priv_path.parent.mkdir(parents=True, exist_ok=True)
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(pub_pem)
        with contextlib.suppress(OSError):
            os.chmod(priv_path, 0o600)
        key_note = "New Ed25519 keypair created."
    else:
        key_note = "Existing Ed25519 keypair preserved."

    token = issue_license(
        private_key_pem=priv_path.read_bytes(),
        holder_name=holder,
        holder_email=email,
        organization=org,
        expires_days=days,
        allowed_domains=[],
        tier="enterprise",
    )
    manager = LicenseManager(public_key_pem=pub_path.read_bytes())
    info = manager.activate(token)
    _record_issued_license(info.license_id, holder, email, org, "enterprise", days, [])

    console.print(
        Panel(
            f"[bold green]Admin setup complete! Full access activated on this machine.[/bold green]\n\n"
            f"[cyan]Keys:[/cyan] {key_note}\n"
            f"[cyan]Private key (KEEP SECRET, never share):[/cyan] {priv_path}\n"
            f"[cyan]Public key (ship with app):[/cyan] {pub_path}\n"
            f"[cyan]Admin License ID:[/cyan] {info.license_id}\n"
            f"[cyan]Tier:[/cyan] enterprise (no domain restriction, {info.days_remaining} days left)\n"
            f"[cyan]Saved to:[/cyan] config/sentinel.lic",
            title="SENTINEL ADMIN READY",
            border_style="green",
        )
    )


@license_cli.command("keygen")
@click.option(
    "--private-out", default="config/license_private.pem", help="Path to write Ed25519 private key (keep secret!)"
)
@click.option(
    "--public-out", default="config/license_public.pem", help="Path to write Ed25519 public key (distribute with app)"
)
@click.option("--force", is_flag=True, help="Overwrite existing key files")
def keygen_cmd(private_out: str, public_out: str, force: bool) -> None:
    """Generate a new Ed25519 issuer keypair for signing offensive licenses."""
    priv_path = Path(private_out)
    pub_path = Path(public_out)
    if not force and (priv_path.exists() or pub_path.exists()):
        console.print("[red]Key file already exists. Pass --force to overwrite.[/red]")
        sys.exit(1)

    priv_pem, pub_pem = generate_keypair()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    with contextlib.suppress(OSError):
        os.chmod(priv_path, 0o600)

    console.print(
        Panel(
            f"[bold green]Ed25519 issuer keypair generated.[/bold green]\n\n"
            f"[cyan]Private key (KEEP SECRET, offline only):[/cyan] {priv_path}\n"
            f"[cyan]Public key (embed/deploy with SENTINEL):[/cyan] {pub_path}",
            title="SENTINEL LICENSE AUTHORITY",
            border_style="green",
        )
    )


@license_cli.command("issue")
@click.option("--private-key", default="config/license_private.pem", help="Path to Ed25519 issuer private key")
@click.option("--holder", required=True, help="Authorized cybersecurity professional's full name")
@click.option("--email", required=True, help="Professional's email address")
@click.option("--org", default="Authorized Security Team", help="Organization / consultancy name")
@click.option("--days", default=365, type=int, help="Validity duration in days")
@click.option(
    "--domain", "domains", multiple=True, help="Optional authorized target domain (repeatable, supports *.example.com)"
)
@click.option("--tier", type=click.Choice(["offensive", "enterprise"]), default="offensive", help="License tier")
@click.option("--out", default=None, help="Optional file path to write the issued .lic token")
def issue_cmd(
    private_key: str,
    holder: str,
    email: str,
    org: str,
    days: int,
    domains: tuple[str, ...],
    tier: str,
    out: str | None,
) -> None:
    """Issue a signed offensive license token for an authorized cybersecurity professional."""
    key_path = Path(private_key)
    if not key_path.is_file():
        console.print(f"[red]Private key not found at {key_path}. Run 'sentinel-license keygen' first.[/red]")
        sys.exit(1)

    token = issue_license(
        private_key_pem=key_path.read_bytes(),
        holder_name=holder,
        holder_email=email,
        organization=org,
        expires_days=days,
        allowed_domains=list(domains),
        tier=tier,
    )
    pub_path = key_path.with_name("license_public.pem")
    issued_id = "unknown"
    if pub_path.is_file():
        with contextlib.suppress(LicenseError):
            issued_id = verify_license_token(token, pub_path.read_bytes()).license_id
    _record_issued_license(issued_id, holder, email, org, tier, days, list(domains))

    if out:
        out_path = Path(out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(token + "\n", encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(out_path, 0o600)
        console.print(f"[green]License written to {out_path}[/green]")

    console.print(
        Panel(
            f"[bold green]Offensive License Issued[/bold green]\n\n"
            f"[cyan]Holder:[/cyan] {holder} <{email}>\n"
            f"[cyan]Organization:[/cyan] {org}\n"
            f"[cyan]Tier:[/cyan] {tier}\n"
            f"[cyan]Validity:[/cyan] {days} days\n"
            f"[cyan]Domain Scope:[/cyan] {', '.join(domains) if domains else 'Any authorized engagement scope'}\n\n"
            f"[bold yellow]Token:[/bold yellow]\n{token}",
            title="ISSUED LICENSE",
            border_style="cyan",
        )
    )


@license_cli.command("activate")
@click.argument("token")
def activate_cmd(token: str) -> None:
    """Verify and activate an offensive license token locally."""
    manager = LicenseManager()
    try:
        info = manager.activate(token)
    except LicenseError as exc:
        console.print(f"[red]Activation failed: {exc.message}[/red]")
        sys.exit(1)

    console.print(
        Panel(
            f"[bold green]License activated![/bold green]\n\n"
            f"[cyan]License ID:[/cyan] {info.license_id}\n"
            f"[cyan]Holder:[/cyan] {info.holder_name} <{info.holder_email}>\n"
            f"[cyan]Organization:[/cyan] {info.organization}\n"
            f"[cyan]Expires:[/cyan] {info.expires_at.date().isoformat()} ({info.days_remaining} days left)",
            title="LICENSE ACTIVE",
            border_style="green",
        )
    )


@license_cli.command("verify")
@click.argument("token")
@click.option("--public-key", default="config/license_public.pem", help="Path to Ed25519 public key")
@click.option("--target", default=None, help="Optional target URL to verify against license domain scope")
def verify_cmd(token: str, public_key: str, target: str | None) -> None:
    """Verify a license token against the public key."""
    pub_path = Path(public_key)
    if not pub_path.is_file():
        console.print(f"[red]Public key not found at {pub_path}[/red]")
        sys.exit(1)
    try:
        manager = LicenseManager(public_key_pem=pub_path.read_bytes())
        info = verify_license_token(
            token, pub_path.read_bytes(), revoked_ids=manager.load_revoked_ids(), target_url=target
        )
    except LicenseError as exc:
        console.print(f"[red]INVALID: {exc.message}[/red]")
        sys.exit(1)

    console.print(
        f"[green]VALID[/green] — {info.license_id} ({info.holder_name} <{info.holder_email}>, expires {info.expires_at.date().isoformat()})"
    )


@license_cli.command("status")
def status_cmd() -> None:
    """Show current license status and module tier counts."""
    manager = LicenseManager()
    st = manager.get_status()
    table = Table(title="SENTINEL License Status")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    table.add_row(
        "Active Tier Unlocked", "[green]YES[/green]" if st["licensed"] else "[red]NO (Defensive-only mode)[/red]"
    )
    table.add_row("Public Key Configured", "Yes" if st["public_key_configured"] else "No")
    table.add_row("Status", st["reason"])
    if st["licensed"]:
        table.add_row("License ID", str(st["license_id"]))
        table.add_row("Holder", f"{st['holder_name']} <{st['holder_email']}>")
        table.add_row("Organization", str(st["organization"]))
        table.add_row("Tier", str(st["tier"]))
        table.add_row("Expires", f"{st['expires_at']} ({st['days_remaining']} days remaining)")
        table.add_row("Allowed Domains", ", ".join(st["allowed_domains"]) or "Any authorized scope")
    table.add_row("Core Modules (Defensive)", str(len(DEFENSIVE_MODULES)))
    table.add_row("Active Modules (Offensive)", str(len(OFFENSIVE_MODULES)))
    console.print(table)


@license_cli.command("revoke")
@click.argument("license_id")
@click.option("--reason", default="Revoked by administrator", help="Reason for revocation")
def revoke_cmd(license_id: str, reason: str) -> None:
    """Revoke an offensive license ID locally."""
    manager = LicenseManager()
    manager.revoke_license(license_id, reason=reason)
    console.print(f"[yellow]License '{license_id}' has been revoked ({reason}).[/yellow]")


@license_cli.command("list-issued")
def list_issued_cmd() -> None:
    """List all licenses issued from this admin machine and their revocation status."""
    if not ISSUED_LEDGER_PATH.is_file():
        console.print("[yellow]No issued licenses recorded yet.[/yellow]")
        return
    try:
        entries = json.loads(ISSUED_LEDGER_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        console.print("[red]Could not read issued license ledger.[/red]")
        sys.exit(1)

    revoked = LicenseManager().load_revoked_ids()
    table = Table(title="Issued SENTINEL Licenses")
    table.add_column("License ID", style="cyan")
    table.add_column("Holder", style="white")
    table.add_column("Org", style="white")
    table.add_column("Tier", style="green")
    table.add_column("Domains", style="yellow")
    table.add_column("Status")
    for item in entries:
        lid = str(item.get("license_id", ""))
        st = "[red]REVOKED[/red]" if lid in revoked else "[green]ACTIVE[/green]"
        doms = ", ".join(item.get("allowed_domains") or []) or "Unrestricted"
        table.add_row(
            lid,
            f"{item.get('holder_name', '')} <{item.get('holder_email', '')}>",
            str(item.get("organization", "")),
            str(item.get("tier", "")),
            doms,
            st,
        )
    console.print(table)
