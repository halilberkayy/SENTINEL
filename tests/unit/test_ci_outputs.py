"""The files the GitHub Action reads: they must exist and use the keys action.yml parses."""

import json
import re
from pathlib import Path

from click.testing import CliRunner

from sentinel_dast.cli.commands import main, write_ci_outputs

ACTION = Path(__file__).resolve().parents[2] / "action.yml"


class FakeScanner:
    def export_results(self, format_type: str) -> str:
        return f"report as {format_type}"


SUMMARY = {
    "target": "https://example.com",
    "total_modules": 2,
    "total_vulnerabilities": 3,
    "vulnerability_counts": {"critical": 0, "high": 1, "medium": 2, "low": 0, "info": 0},
}


def test_json_summary_uses_the_keys_the_action_reads(tmp_path: Path) -> None:
    summary_path = tmp_path / "nested" / "summary.json"
    write_ci_outputs(FakeScanner(), SUMMARY, "sarif", None, str(summary_path))
    data = json.loads(summary_path.read_text())
    assert data["total_vulnerabilities"] == 3
    assert data["severity_counts"]["high"] == 1
    assert data["severity_counts"]["medium"] == 2


def test_output_file_holds_the_report_in_the_requested_format(tmp_path: Path) -> None:
    report = tmp_path / "out" / "scan.sarif"
    write_ci_outputs(FakeScanner(), SUMMARY, "sarif", str(report), None)
    assert report.read_text() == "report as sarif"


def test_every_flag_the_action_passes_exists_on_the_cli() -> None:
    help_text = CliRunner().invoke(main, ["--help"]).output
    passed = set(re.findall(r"(--[a-z][a-z-]+)", ACTION.read_text().split("Run vulnerability scan", 1)[1]))
    passed -= {"--quiet", "--upgrade", "--no-cache-dir"}  # pip flags
    missing = sorted(flag for flag in passed if flag not in help_text)
    assert not missing, f"action.yml passes flags the CLI does not have: {missing}"


def test_every_cli_profile_resolves_to_registered_modules() -> None:
    from sentinel_dast.core.scan_templates import PROFILES
    from sentinel_dast.core.scanner_engine import MODULE_REGISTRY

    choices = next(p for p in main.params if p.name == "profile").type.choices
    for name in choices:
        assert name in PROFILES, f"--profile {name} has no module list"
        unknown = [m for m in PROFILES[name] if m not in MODULE_REGISTRY]
        assert not unknown, f"--profile {name} names unregistered modules: {unknown}"
