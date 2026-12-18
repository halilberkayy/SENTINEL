#!/usr/bin/env python3
"""Recall on deliberately vulnerable applications: OWASP Juice Shop and DVWA.

    python scripts/realapp_check.py --markdown realapp.md
    python scripts/realapp_check.py --app juice-shop
    python scripts/realapp_check.py --discovery --markdown discovery.md

The lab twins in scripts/benchmark.py are small and written for SENTINEL; these
apps are not. Each runs in Docker on 127.0.0.1 only, and each case points one
module at an endpoint whose weakness the app documents (Juice Shop challenge,
DVWA module at security level "low"). A case counts when the module reports a
non-info finding of the expected type.

--discovery measures something else: one crawl scan per app that starts from
the home page only, with the same modules, and counts a case when a finding of
the expected type names the documented endpoint (site-wide cases such as
headers or /ftp count on any matching finding). That is the share of these
weaknesses a scan finds without being pointed at them.

DVWA needs a session: the script creates the database, logs in with the
image's default lab credentials, sets the level to low and hands the session
cookie to the engine. Nothing here touches logout or setup pages during scans.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from benchmark import _free_port, _lab_license  # noqa: E402

from sentinel_dast.core.config import Config  # noqa: E402
from sentinel_dast.core.scanner_engine import ScannerEngine  # noqa: E402

JUICE_SHOP = "bkimminich/juice-shop:v20.5.0"
DVWA = "vulnerables/web-dvwa:latest"
# The image's documented default lab login, not a secret.
DVWA_USER, DVWA_PASSWORD = "admin", "password"  # noqa: S105


@dataclass
class Case:
    name: str
    module: str
    path: str
    finding: str  # regex over the finding type
    reference: str  # where the app documents the weakness
    # --discovery: regex a finding must contain to count; default the endpoint path.
    # Wider only where the app documents the weakness as API-wide.
    where: str = ""


JUICE_CASES = [
    Case("sqli", "sqli_scanner", "/rest/products/search?q=apple", r"sql", "challenge: Union SQL Injection"),
    Case(
        "error disclosure",
        "exception_scanner",
        "/rest/products/search?q=apple",
        r"information_disclosure",
        "challenge: Error Handling",
    ),
    Case(
        "open redirect",
        "open_redirect",
        "/redirect?to=https://github.com/juice-shop/juice-shop",
        r"redirect",
        "challenge: Allowlist Bypass",
    ),
    Case(
        "cors",
        "cors_scanner",
        "/api/Products",
        r"cors",
        "Access-Control-Allow-Origin: * on the API",
        where=r"/api/[A-Z]",
    ),
    Case("headers", "headers_scanner", "/", r"header|csp", "no Content-Security-Policy"),
    Case(
        "directory listing",
        "directory_scanner",
        "/",
        r"directory_listing",
        "challenge: Confidential Document (/ftp)",
    ),
    Case(
        "exposed metrics",
        "directory_scanner",
        "/",
        r"exposed_metrics",
        "challenge: Exposed Metrics (/metrics)",
    ),
]

DVWA_CASES = [
    Case("sqli", "sqli_scanner", "/vulnerabilities/sqli/?id=1&Submit=Submit", r"sql", "module: SQL Injection"),
    Case(
        "blind sqli",
        "sqli_scanner",
        "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
        r"sql",
        "module: SQL Injection (Blind)",
    ),
    Case("reflected xss", "xss_scanner", "/vulnerabilities/xss_r/?name=guest", r"xss", "module: XSS (Reflected)"),
    Case(
        "file inclusion",
        "lfi_scanner",
        "/vulnerabilities/fi/?page=include.php",
        r"lfi|file|traversal|inclusion",
        "module: File Inclusion",
    ),
    Case(
        "command injection",
        "cmd_injection",
        "/vulnerabilities/exec/",
        r"cmd|command",
        "module: Command Injection (POST form)",
    ),
    Case(
        "csrf",
        "csrf_scanner",
        "/vulnerabilities/csrf/",
        r"csrf",
        "module: CSRF",
    ),
]


@dataclass
class Outcome:
    app: str
    case: str
    module: str
    path: str
    reference: str
    detected: bool
    types: list[str] = field(default_factory=list)
    status: str = ""
    seconds: float = 0.0


def _docker(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("docker")
    if binary is None:
        raise RuntimeError("docker is not on PATH")
    return subprocess.run([binary, *args], check=check, capture_output=True, text=True, timeout=600)  # noqa: S603


class App:
    def __init__(self, image: str, container_port: int, ready_path: str) -> None:
        self.image, self.container_port, self.ready_path = image, container_port, ready_path
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.name = f"sentinel-realapp-{secrets.token_hex(3)}"

    def __enter__(self) -> App:
        _docker(
            "run",
            "-d",
            "--rm",
            "--name",
            self.name,
            "-p",
            f"127.0.0.1:{self.port}:{self.container_port}",
            self.image,
            check=True,
        )
        return self

    def __exit__(self, *exc: object) -> None:
        _docker("stop", "-t", "5", self.name)

    async def wait(self) -> None:
        deadline = time.monotonic() + 240
        async with aiohttp.ClientSession() as session:
            while time.monotonic() < deadline:
                try:
                    async with session.get(self.base + self.ready_path, allow_redirects=False) as response:
                        if response.status < 500:
                            return
                except (aiohttp.ClientError, OSError):
                    pass
                await asyncio.sleep(3)
        raise RuntimeError(f"{self.image} did not come up")


def _token(html: str) -> str:
    match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", html)
    if not match:
        raise RuntimeError("no user_token on the DVWA page")
    return match.group(1)


async def dvwa_session(base: str) -> str:
    """Create the database, log in, set security to low; return the Cookie header."""
    jar = aiohttp.CookieJar(unsafe=True)  # 127.0.0.1 is an IP address
    async with aiohttp.ClientSession(cookie_jar=jar) as session:
        async with session.get(f"{base}/setup.php") as response:
            token = _token(await response.text())
        async with session.post(
            f"{base}/setup.php", data={"create_db": "Create / Reset Database", "user_token": token}
        ):
            pass
        async with session.get(f"{base}/login.php") as response:
            token = _token(await response.text())
        login = {"username": DVWA_USER, "password": DVWA_PASSWORD, "Login": "Login", "user_token": token}
        async with session.post(f"{base}/login.php", data=login, allow_redirects=False) as response:
            if "index.php" not in response.headers.get("Location", ""):
                raise RuntimeError("DVWA login failed")
        async with session.get(f"{base}/security.php") as response:
            token = _token(await response.text())
        async with session.post(
            f"{base}/security.php", data={"security": "low", "seclev_submit": "Submit", "user_token": token}
        ):
            pass
        cookies = {c.key: c.value for c in jar}
    cookies["security"] = "low"
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


async def run_case(app: str, base: str, case: Case, licenses: Any, headers: dict[str, str] | None) -> Outcome:
    engine = ScannerEngine(Config(), license_manager=licenses, auth_headers=headers)
    # Loopback is refused by default (SSRF guard); allow exactly this app's origin.
    engine.config.validate_target = lambda target: target.startswith(base)  # type: ignore[method-assign]
    started = time.monotonic()
    results = await engine.scan_target(base + case.path, module_names=[case.module])
    pattern = re.compile(case.finding, re.I)
    types: set[str] = set()
    status = ""
    for result in results:
        if result.module_name != case.module:
            continue
        status = result.status
        for vuln in result.vulnerabilities:
            vtype = str(vuln.get("type") or vuln.get("title") or "")
            if pattern.search(vtype) and str(vuln.get("severity") or "").lower() != "info":
                types.add(vtype)
    return Outcome(
        app,
        case.name,
        case.module,
        case.path,
        case.reference,
        bool(types),
        sorted(types),
        status,
        round(time.monotonic() - started, 1),
    )


# Pages a crawl must not open in DVWA: they end the session, reset the
# database, change the security level or the admin password.
_DVWA_UNSAFE = re.compile(r"logout|setup\.php|security\.php|password_new|/csrf/\?", re.I)


def _matches(vuln: dict[str, Any], pattern: re.Pattern[str]) -> str:
    vtype = str(vuln.get("type") or vuln.get("title") or "")
    if pattern.search(vtype) and str(vuln.get("severity") or "").lower() != "info":
        return vtype
    return ""


async def run_discovery(
    app: str,
    base: str,
    start: str,
    cases: list[Case],
    licenses: Any,
    headers: dict[str, str] | None,
    budget: float = 0.0,
) -> list[Outcome]:
    config = Config()
    if budget:
        config.scanner.module_budget_seconds = budget
    engine = ScannerEngine(config, license_manager=licenses, auth_headers=headers)
    engine.config.validate_target = lambda target: target.startswith(base)  # type: ignore[method-assign]
    if app == "dvwa":
        allowed = engine.http_client.is_in_scope
        engine.http_client.is_in_scope = lambda url: allowed(url) and not _DVWA_UNSAFE.search(url)  # type: ignore[method-assign]
    modules = list(dict.fromkeys(case.module for case in cases))
    started = time.monotonic()
    results = await engine.scan_target(base + start, module_names=modules, crawl=True)
    seconds = round(time.monotonic() - started, 1)
    outcomes = []
    for case in cases:
        pattern = re.compile(case.finding, re.I)
        endpoint = case.path.split("?", 1)[0]
        site_wide = endpoint == "/"
        location = re.compile(case.where or re.escape(endpoint))
        types: set[str] = set()
        status = ""
        for result in results:
            if result.module_name != case.module:
                continue
            status = result.status
            for vuln in result.vulnerabilities:
                vtype = _matches(vuln, pattern)
                if vtype and (site_wide or location.search(json.dumps(vuln, default=str))):
                    types.add(vtype)
        outcomes.append(
            Outcome(app, case.name, case.module, case.path, case.reference, bool(types), sorted(types), status, seconds)
        )
    return outcomes


async def run(apps: list[str], discovery: bool = False, budget: float = 0.0) -> list[Outcome]:
    outcomes: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp:
        licenses = _lab_license(Path(tmp))
        if "juice-shop" in apps:
            with App(JUICE_SHOP, 3000, "/rest/admin/application-version") as juice:
                await juice.wait()
                if discovery:
                    outcomes += await run_discovery("juice-shop", juice.base, "/", JUICE_CASES, licenses, None, budget)
                else:
                    for case in JUICE_CASES:
                        outcomes.append(await run_case("juice-shop", juice.base, case, licenses, None))
        if "dvwa" in apps:
            with App(DVWA, 80, "/login.php") as dvwa:
                await dvwa.wait()
                await asyncio.sleep(5)  # MySQL inside the image starts after Apache
                cookie = await dvwa_session(dvwa.base)
                if discovery:
                    outcomes += await run_discovery(
                        "dvwa", dvwa.base, "/index.php", DVWA_CASES, licenses, {"Cookie": cookie}, budget
                    )
                else:
                    for case in DVWA_CASES:
                        outcomes.append(await run_case("dvwa", dvwa.base, case, licenses, {"Cookie": cookie}))
    return outcomes


def markdown(outcomes: list[Outcome], discovery: bool = False) -> str:
    lines = []
    found = "found from the home page" if discovery else "reported"
    for app in dict.fromkeys(o.app for o in outcomes):
        mine = [o for o in outcomes if o.app == app]
        image = JUICE_SHOP if app == "juice-shop" else DVWA
        lines += [
            f"**{app}** (`{image}`): {sum(o.detected for o in mine)}/{len(mine)} documented weaknesses {found}.",
            "",
            "| Case | Module | Endpoint | Documented as | Reported | Finding types |",
            "|---|---|---|---|---|---|",
        ]
        for o in mine:
            path = o.path.replace("|", "\\|")
            lines.append(
                f"| {o.case} | {o.module} | `{path}` | {o.reference} | {'yes' if o.detected else '**no**'} | "
                f"{', '.join(o.types)[:80] or '-'} |"
            )
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app", choices=["juice-shop", "dvwa", "all"], default="all")
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument(
        "--discovery", action="store_true", help="start from the home page with crawling instead of each endpoint"
    )
    parser.add_argument(
        "--module-budget", type=float, default=0.0, help="scanner.module_budget_seconds for --discovery (default 45)"
    )
    parser.add_argument("--min-recall", type=float, default=0.0, help="exit 1 below this share of cases reported")
    args = parser.parse_args()
    apps = ["juice-shop", "dvwa"] if args.app == "all" else [args.app]
    outcomes = asyncio.run(run(apps, discovery=args.discovery, budget=args.module_budget))
    table = markdown(outcomes, discovery=args.discovery)
    print(table)
    if args.json:
        args.json.write_text(json.dumps([asdict(o) for o in outcomes], indent=2), encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(table, encoding="utf-8")
    recall = sum(o.detected for o in outcomes) / max(len(outcomes), 1)
    return 1 if recall < args.min_recall else 0


if __name__ == "__main__":
    raise SystemExit(main())
