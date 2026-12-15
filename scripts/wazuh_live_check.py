#!/usr/bin/env python3
"""Check deploy/wazuh/sentinel_rules.xml in a real Wazuh manager.

    python scripts/wazuh_live_check.py --markdown wazuh.md

Starts wazuh/wazuh-manager with the rules mounted, builds SENTINEL events with
the same code the JSONL sink uses (``core.siem.build_events``) and runs each
through ``wazuh-logtest -U rule:level:decoder``: every severity must hit its
rule and level, and a new high finding from sentinel-monitor must hit 100509.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from sentinel_dast.core.siem import build_events  # noqa: E402

IMAGE = "wazuh/wazuh-manager:4.14.11"
RULES = ROOT / "deploy" / "wazuh" / "sentinel_rules.xml"

# (label, severity, monitor-new?, expected rule, expected level)
CASES = [
    ("critical finding", "critical", None, 100501, 13),
    ("high finding", "high", None, 100502, 10),
    ("medium finding", "medium", None, 100503, 7),
    ("low finding", "low", None, 100504, 4),
    ("info finding", "info", None, 100505, 2),
    ("high finding already seen by the monitor", "high", False, 100502, 10),
    ("high finding new since the last monitor run", "high", True, 100509, 12),
    ("critical finding new since the last monitor run", "critical", True, 100509, 12),
]


def _docker(*args: str, stdin: str | None = None, check: bool = False) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("docker")
    if binary is None:
        raise RuntimeError("docker is not on PATH")
    return subprocess.run(  # noqa: S603
        [binary, *args], input=stdin, check=check, capture_output=True, text=True, timeout=120
    )


def _event(severity: str, new: bool | None) -> str:
    results = [
        {
            "module_name": "xss_scanner",
            "vulnerabilities": [
                {
                    "title": f"Reflected XSS ({severity})",
                    "type": "xss_reflected",
                    "severity": severity,
                    "evidence": {"url": "https://app.example.com/search?q=1"},
                }
            ],
        }
    ]
    plain = build_events(results, "https://app.example.com", "wazuh-check")
    if new is None:
        return json.dumps(plain[0])
    ids = {plain[0]["vulnerability"]["id"]} if new else set()
    return json.dumps(build_events(results, "https://app.example.com", "wazuh-check", new_ids=ids)[0])


def _wait(name: str) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        probe = _docker("exec", "-i", name, "/var/ossec/bin/wazuh-logtest", stdin="{}\n")
        if "Phase 1" in probe.stdout + probe.stderr:  # logtest writes to stderr
            return
        time.sleep(3)
    raise RuntimeError("wazuh-logtest did not answer")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()

    name = f"sentinel-wazuh-{secrets.token_hex(3)}"
    _docker(
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "-v",
        f"{RULES}:/var/ossec/etc/rules/sentinel_rules.xml:ro",
        args.image,
        check=True,
    )
    rows, failed = [], 0
    try:
        _wait(name)
        version = _docker("exec", name, "/var/ossec/bin/wazuh-control", "info", "-v").stdout.strip()
        for label, severity, new, rule, level in CASES:
            run = _docker(
                "exec", "-i", name, "/var/ossec/bin/wazuh-logtest", "-U", f"{rule}:{level}:json",
                stdin=_event(severity, new) + "\n",
            )  # fmt: skip
            output = run.stdout + run.stderr
            ok = run.returncode == 0 and "Unit test OK" in output
            failed += not ok
            got = next((ln.split("'")[1] for ln in output.splitlines() if ln.strip().startswith("id:")), "-")
            rows.append(f"| {label} | {rule} / {level} | {got} | {'ok' if ok else '**fail**'} |")
    finally:
        _docker("stop", "-t", "5", name)

    table = "\n".join(
        [
            f"Wazuh manager {version}, `wazuh-logtest -U`: {len(CASES) - failed}/{len(CASES)} cases as expected.",
            "",
            "| Event | Expected rule / level | Rule fired | Result |",
            "|---|---|---|---|",
            *rows,
        ]
    )
    print(table)
    if args.markdown:
        args.markdown.write_text(table + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
