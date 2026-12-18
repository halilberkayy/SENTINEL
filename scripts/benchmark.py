#!/usr/bin/env python3
"""Measure detection against the local lab: true positives, misses and false positives.

    python scripts/benchmark.py                       # all cases, table on stdout
    python scripts/benchmark.py --cases sqli,xss      # a subset
    python scripts/benchmark.py --json out.json --markdown docs/BENCHMARK.md
    python scripts/benchmark.py --min-recall 0.8 --max-false-positives 0   # CI gate

The lab (benchmarks/lab_app.py) runs on 127.0.0.1 for the length of the run.
Offensive modules need a license; the script mints a throwaway Ed25519 key and
a license valid only for 127.0.0.1, so no real license is read or needed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import socket
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402

import sentinel_dast  # noqa: E402,F401 - installs the Python 3.10 datetime.UTC shim
from sentinel_dast.blueteam.purple_loop import evaluate_detection, format_markdown  # noqa: E402
from sentinel_dast.core.config import Config  # noqa: E402
from sentinel_dast.core.scanner_engine import ScannerEngine  # noqa: E402
from sentinel_dast.core.security.licensing import LicenseManager, generate_keypair, issue_license  # noqa: E402


@dataclass(frozen=True)
class Case:
    name: str
    module: str
    path: str  # with the query string; prefixed by /vuln or /safe
    finding: str  # regex over the finding type that counts as a detection


CASES = [
    Case("xss", "xss_scanner", "/xss?q=laptop", r"xss"),
    Case("sqli", "sqli_scanner", "/sqli?id=1", r"sql"),
    Case("cmd", "cmd_injection", "/cmd?host=example.com", r"cmd|command"),
    Case("lfi", "lfi_scanner", "/lfi?file=welcome.txt", r"lfi|file|traversal|inclusion"),
    Case("redirect", "open_redirect", "/redirect?next=/home", r"redirect"),
    Case("ssti", "ssti_scanner", "/ssti?name=guest", r"ssti|template"),
    Case("cors", "cors_scanner", "/cors", r"cors"),
    Case("headers", "headers_scanner", "/headers", r"missing_header|header"),
    Case("ssrf", "ssrf_scanner", "/fetch?url=https://feeds.lab.test/news.xml", r"ssrf"),
    Case("xxe", "xxe_scanner", "/xml", r"xxe"),
    Case("nosqli", "nosqli_scanner", "/nosql?user=alice", r"nosql"),
    Case("crlf", "crlf_scanner", "/lang?lang=en", r"crlf"),
]


@dataclass
class Outcome:
    case: str
    module: str
    variant: str  # vuln | safe
    detected: bool
    finding_types: list[str] = field(default_factory=list)
    status: str = ""
    seconds: float = 0.0
    findings: list[dict] = field(default_factory=list, repr=False)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class LabServer:
    def __init__(self, host: str = "127.0.0.1") -> None:
        """``host`` stays loopback unless a caller needs a container to reach the lab."""
        from benchmarks.lab_app import app

        self.host = host
        self.port = _free_port()
        self.base = f"http://{host}:{self.port}"
        self.server = uvicorn.Server(
            uvicorn.Config(app, host=host, port=self.port, log_level="warning", access_log=False)
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> LabServer:
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("lab server did not start")
            time.sleep(0.05)
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def _lab_license(tmp: Path) -> LicenseManager:
    private_pem, public_pem = generate_keypair()
    token = issue_license(
        private_pem,
        "Benchmark",
        "benchmark@localhost",
        "SENTINEL benchmark",
        expires_days=1,
        allowed_domains=["127.0.0.1", "localhost"],
    )
    return LicenseManager(public_key_pem=public_pem, license_token=token, revocation_file=tmp / "revoked.json")


async def _run_one(case: Case, variant: str, base: str, licenses: LicenseManager) -> Outcome:
    url = f"{base}/{variant}{case.path}"
    engine = ScannerEngine(Config(), license_manager=licenses)
    # Loopback is refused by default (SSRF guard); allow exactly the lab origin.
    engine.config.validate_target = lambda target: target.startswith(base)  # type: ignore[method-assign]
    started = time.monotonic()
    results = await engine.scan_target(url, module_names=[case.module])
    pattern = re.compile(case.finding, re.I)
    types: list[str] = []
    matched: list[dict] = []
    status = ""
    for result in results:
        if result.module_name != case.module:
            continue  # ChainAnalyzer and friends
        status = result.status
        for vuln in result.vulnerabilities:
            vtype = str(vuln.get("type") or "")
            if pattern.search(vtype) and str(vuln.get("severity") or "").lower() != "info":
                types.append(vtype)
                matched.append(vuln)
    return Outcome(
        case.name, case.module, variant, bool(types), sorted(set(types)), status, time.monotonic() - started, matched
    )


async def run(cases: list[Case]) -> tuple[list[Outcome], str]:
    """Run every case; return the outcomes and the lab's access log for the purple loop."""
    from benchmarks.lab_app import ACCESS_LOG

    ACCESS_LOG.clear()
    outcomes: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp, LabServer() as lab:
        licenses = _lab_license(Path(tmp))
        for case in cases:
            for variant in ("vuln", "safe"):
                outcome = await _run_one(case, variant, lab.base, licenses)
                outcomes.append(outcome)
                mark = "hit " if outcome.detected else "miss"
                print(
                    f"  {case.name:<9} {variant:<4} {mark} {outcome.seconds:5.1f}s {outcome.finding_types}", flush=True
                )
    return outcomes, "\n".join(ACCESS_LOG)


def summarise(outcomes: list[Outcome]) -> dict:
    vuln = [o for o in outcomes if o.variant == "vuln"]
    safe = [o for o in outcomes if o.variant == "safe"]
    tp = sum(o.detected for o in vuln)
    fp = sum(o.detected for o in safe)
    return {
        "true_positives": tp,
        "false_negatives": len(vuln) - tp,
        "false_positives": fp,
        "true_negatives": len(safe) - fp,
        "recall": round(tp / len(vuln), 3) if vuln else 0.0,
        "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
    }


def markdown(outcomes: list[Outcome], summary: dict) -> str:
    by_case: dict[str, dict[str, Outcome]] = {}
    for o in outcomes:
        by_case.setdefault(o.case, {})[o.variant] = o
    lines = [
        "| Case | Module | Vulnerable endpoint | Safe twin | Finding types |",
        "|------|--------|---------------------|-----------|---------------|",
    ]
    for name, pair in by_case.items():
        v, s = pair.get("vuln"), pair.get("safe")
        hit = "detected" if v and v.detected else "**missed**"
        clean = "**false positive**" if s and s.detected else "clean"
        types = ", ".join(sorted(set((v.finding_types if v else []) + (s.finding_types if s else [])))) or "-"
        lines.append(f"| {name} | `{(v or s).module}` | {hit} | {clean} | {types} |")
    lines += [
        "",
        f"Recall {summary['recall']:.0%} ({summary['true_positives']}/"
        f"{summary['true_positives'] + summary['false_negatives']}), "
        f"false positives {summary['false_positives']}/{summary['false_positives'] + summary['true_negatives']}.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", help="comma-separated case names (default: all)")
    parser.add_argument("--json", type=Path, help="write raw outcomes and the summary here")
    parser.add_argument("--markdown", type=Path, help="write the results table here")
    parser.add_argument("--min-recall", type=float, default=None, help="exit 1 if recall falls below this")
    parser.add_argument("--max-false-positives", type=int, default=None, help="exit 1 above this many")
    args = parser.parse_args(argv)

    cases = CASES
    if args.cases:
        wanted = {c.strip() for c in args.cases.split(",") if c.strip()}
        unknown = wanted - {c.name for c in CASES}
        if unknown:
            parser.error(f"unknown case(s): {', '.join(sorted(unknown))}")
        cases = [c for c in CASES if c.name in wanted]

    os.environ.setdefault("SENTINEL_LOG_LEVEL", "WARNING")
    logging.disable(logging.INFO)  # module progress logs drown the table
    print(f"Running {len(cases)} case(s) against the lab, vulnerable and safe variant each:")
    outcomes, access_log = asyncio.run(run(cases))
    summary = summarise(outcomes)
    table = markdown(outcomes, summary)
    print()
    print(table)

    # Purple loop: did the Blue Team detectors see the payloads that worked?
    proven = [finding for o in outcomes if o.variant == "vuln" for finding in o.findings]
    purple = evaluate_detection(proven, access_log)
    purple_table = format_markdown(purple)
    print()
    print("Purple loop (proven payloads vs. the lab's access log):")
    print(purple_table)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(
                {
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "summary": summary,
                    "outcomes": [{k: v for k, v in asdict(o).items() if k != "findings"} for o in outcomes],
                    "purple": purple.to_dict(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(
            "## Detection\n\n" + table + "\n\n## Purple loop\n\n" + purple_table + "\n", encoding="utf-8"
        )

    failed = False
    if args.min_recall is not None and summary["recall"] < args.min_recall:
        print(f"FAIL: recall {summary['recall']} < {args.min_recall}")
        failed = True
    if args.max_false_positives is not None and summary["false_positives"] > args.max_false_positives:
        print(f"FAIL: {summary['false_positives']} false positives > {args.max_false_positives}")
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
