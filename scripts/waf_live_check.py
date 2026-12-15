#!/usr/bin/env python3
"""Run SENTINEL's generated ModSecurity rules in a real ModSecurity (libmodsecurity v3).

    python scripts/benchmark.py --json bench.json          # proven payloads first
    python scripts/waf_live_check.py --bench-json bench.json --markdown waf.md

The lab runs on the host; the OWASP ModSecurity CRS image (nginx) runs in Docker
in front of it as a reverse proxy. Two passes:

- ``sentinel``: SENTINEL's rules loaded next to CRS, with the CRS anomaly
  threshold raised so only SENTINEL's own deny rules can block. This checks that
  the rules load in the real engine and do what the purple loop emulates.
- ``crs``: stock CRS at paranoia level 1, no SENTINEL rules, for comparison.

Each pass replays the payloads the benchmark proved, plus ordinary requests that
must pass. A 403 counts as blocked. Needs Docker; nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import argparse
import http.client
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from benchmark import LabServer, _free_port  # noqa: E402

from sentinel_dast.blueteam.detection_rules import (  # noqa: E402
    _CATEGORY_SIGMA_TEMPLATES,
    _render_modsecurity_rule,
)

IMAGE = "owasp/modsecurity-crs:nginx"
RULES_PATH = "/etc/modsecurity.d/owasp-crs/rules/REQUEST-899-SENTINEL.conf"

# Where each category's proven payload goes in the lab.
TARGETS: dict[str, tuple[str, str]] = {
    "xss": ("/vuln/xss", "q"),
    "sqli": ("/vuln/sqli", "id"),
    "cmd_injection": ("/vuln/cmd", "host"),
    "path_traversal": ("/vuln/lfi", "file"),
    "open_redirect": ("/vuln/redirect", "next"),
    "ssti": ("/vuln/ssti", "name"),
    "ssrf": ("/vuln/fetch", "url"),
    "nosqli": ("/vuln/nosql", "user"),
    "crlf": ("/vuln/lang", "lang"),
    "xxe": ("/vuln/xml", ""),
}

# Ordinary traffic that has to pass. The feed URL is a known trade-off: the
# open-redirect rule blocks any absolute URL in a parameter named like a
# redirect target, which includes "url".
BENIGN: list[tuple[str, str, str]] = [
    ("search", "GET", "/vuln/xss?q=laptop+bag"),
    ("apostrophe in a name", "GET", "/vuln/xss?q=O%27Reilly+books"),
    ("numeric id", "GET", "/vuln/sqli?id=42"),
    ("relative redirect", "GET", "/vuln/redirect?next=%2Faccount"),
    ("document name", "GET", "/vuln/lfi?file=about.txt"),
    ("host name", "GET", "/vuln/cmd?host=example.com"),
    ("person name", "GET", "/vuln/ssti?name=Ada+Lovelace"),
    ("language code", "GET", "/vuln/lang?lang=en-US"),
    ("user lookup", "GET", "/vuln/nosql?user=alice"),
    ("price with a dollar sign", "GET", "/vuln/xss?q=under+%2450"),
    ("feed URL in a url parameter", "GET", "/vuln/fetch?url=https%3A%2F%2Ffeeds.lab.test%2Fnews.xml"),
    ("plain XML body", "POST", "/vuln/xml"),
]
PLAIN_XML = '<?xml version="1.0"?><order><id>7</id><item>book</item></order>'


@dataclass
class Probe:
    kind: str  # attack | benign
    label: str
    method: str
    path: str
    body: str = ""
    status: int = 0

    @property
    def blocked(self) -> bool:
        return self.status == 403


def _attack_probes(bench: dict) -> list[Probe]:
    probes: list[Probe] = []
    seen: set[tuple[str, str]] = set()
    for result in bench.get("purple", {}).get("results", []):
        category, payload = result.get("category"), result.get("payload") or ""
        if category not in TARGETS or not payload or (category, payload) in seen:
            continue
        seen.add((category, payload))
        path, param = TARGETS[category]
        if category == "xxe":
            probes.append(Probe("attack", f"xxe: {payload[:60]}", "POST", path, body=payload))
            continue
        # The CRLF payload is stored already encoded, as it is sent on the wire.
        value = payload if category == "crlf" else quote(payload, safe="")
        probes.append(Probe("attack", f"{category}: {payload[:60]}", "GET", f"{path}?{param}={value}"))
    return probes


def _send(port: int, probe: Probe) -> int:
    path, body = probe.path, probe.body
    if probe.method == "POST" and not body:
        body = PLAIN_XML
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Host": "lab.local", "User-Agent": "sentinel-waf-check", "Accept": "*/*"}
        if probe.method == "POST":
            headers["Content-Type"] = "application/xml"
        connection.request(probe.method, path, body=body.encode() if body else None, headers=headers)
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        connection.close()


def _rules_file(directory: Path) -> Path:
    path = directory / "sentinel.conf"
    path.write_text(
        "\n".join(_render_modsecurity_rule(key, tpl) for key, tpl in _CATEGORY_SIGMA_TEMPLATES.items()),
        encoding="utf-8",
    )
    return path


def _docker(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    """Run the docker CLI with a fixed argument list (no shell)."""
    binary = shutil.which("docker")
    if binary is None:
        raise RuntimeError("docker is not on PATH")
    return subprocess.run([binary, *args], check=check, capture_output=True, text=True)  # noqa: S603


def _lab_host() -> str:
    """Where the lab listens: loopback, or on Linux the docker bridge gateway."""
    if not sys.platform.startswith("linux"):
        return "127.0.0.1"
    gateway = _docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}").stdout.strip()
    if not gateway or not gateway.startswith(("172.", "10.", "192.168.")):
        raise RuntimeError(f"unexpected docker bridge gateway {gateway!r}")
    return gateway


def _run_pass(mode: str, lab_host: str, lab_port: int, probes: list[Probe], rules: Path, image: str) -> dict:
    port = _free_port()
    name = f"sentinel-waf-{mode}-{secrets.token_hex(3)}"
    # The proxy is published on 127.0.0.1 only. On Linux the lab listens on the
    # docker bridge gateway (reachable from containers on that bridge, not from
    # the network); Docker Desktop forwards host.docker.internal to loopback.
    network = ["-p", f"127.0.0.1:{port}:8080"]
    if lab_host == "127.0.0.1":
        backend = f"http://host.docker.internal:{lab_port}"
    else:
        network += ["--add-host", f"lab.internal:{lab_host}"]
        backend = f"http://lab.internal:{lab_port}"
    command = ["run", "-d", "--rm", "--name", name, *network, "-e", f"BACKEND={backend}", "-e", "SERVER_NAME=lab.local"]
    if mode == "sentinel":
        command += ["-e", "ANOMALY_INBOUND=100000", "-v", f"{rules}:{RULES_PATH}:ro"]
    command.append(image)
    _docker(*command, check=True)
    try:
        deadline = time.monotonic() + 90
        while _send(port, Probe("benign", "ready", "GET", "/vuln/xss?q=ready")) == 0:
            if time.monotonic() > deadline:
                raise RuntimeError(f"{name} did not come up")
            time.sleep(1)
        results = []
        for probe in probes:
            replayed = Probe(probe.kind, probe.label, probe.method, probe.path, probe.body)
            replayed.status = _send(port, replayed)
            results.append(replayed)
        logs = _docker("logs", name).stderr
        load_errors = [line for line in logs.splitlines() if "Rules error" in line or "[emerg]" in line]
    finally:
        _docker("stop", "-t", "2", name)
    attacks = [p for p in results if p.kind == "attack"]
    benign = [p for p in results if p.kind == "benign"]
    return {
        "mode": mode,
        "rules_loaded": not load_errors,
        "load_errors": load_errors[:5],
        "attacks_blocked": sum(p.blocked for p in attacks),
        "attacks": len(attacks),
        "benign_passed": sum(not p.blocked and p.status != 0 for p in benign),
        "benign": len(benign),
        "probes": [asdict(p) | {"blocked": p.blocked} for p in results],
    }


def _markdown(passes: list[dict]) -> str:
    lines = ["| Request | Kind | " + " | ".join(p["mode"] for p in passes) + " |"]
    lines.append("|---|---|" + "---|" * len(passes))
    for index, probe in enumerate(passes[0]["probes"]):
        cells = []
        for run in passes:
            status = run["probes"][index]["status"]
            cells.append(f"{'blocked' if status == 403 else 'passed'} ({status})")
        label = probe["label"].replace("|", "\\|")
        lines.append(f"| {label} | {probe['kind']} | " + " | ".join(cells) + " |")
    lines.append("")
    for run in passes:
        lines.append(
            f"- **{run['mode']}**: attacks blocked {run['attacks_blocked']}/{run['attacks']}, "
            f"benign requests passed {run['benign_passed']}/{run['benign']}, "
            f"rules loaded without errors: {'yes' if run['rules_loaded'] else 'no'}"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench-json", type=Path, required=True, help="output of scripts/benchmark.py --json")
    parser.add_argument("--mode", choices=("sentinel", "crs", "both"), default="both")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--json", type=Path, help="write the raw results here")
    parser.add_argument("--markdown", type=Path, help="write the table here")
    parser.add_argument(
        "--min-blocked", type=float, default=None, help="exit 1 if SENTINEL's rules block less than this share"
    )
    args = parser.parse_args()

    bench = json.loads(args.bench_json.read_text(encoding="utf-8"))
    probes = _attack_probes(bench) + [Probe("benign", label, method, path) for label, method, path in BENIGN]
    modes = ["sentinel", "crs"] if args.mode == "both" else [args.mode]
    with tempfile.TemporaryDirectory(prefix="sentinel-waf-") as tmp, LabServer(_lab_host()) as lab:
        rules = _rules_file(Path(tmp))
        passes = [_run_pass(mode, lab.host, lab.port, probes, rules, args.image) for mode in modes]

    table = _markdown(passes)
    print(table)
    if args.json:
        args.json.write_text(json.dumps(passes, indent=2), encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(table, encoding="utf-8")
    if args.min_blocked is not None:
        sentinel = next((p for p in passes if p["mode"] == "sentinel"), None)
        if sentinel and sentinel["attacks"] and sentinel["attacks_blocked"] / sentinel["attacks"] < args.min_blocked:
            return 1
    return 0 if all(p["rules_loaded"] for p in passes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
