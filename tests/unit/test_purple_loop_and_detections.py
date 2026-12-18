"""Purple loop, Blue Team signatures (no alerts on normal traffic), Sigma validation,
the open-redirect module fixes and the benchmark harness."""

import importlib.util
import sys
from pathlib import Path

import pytest

from sentinel_dast.blueteam.detection_rules import (
    _CATEGORY_SIGMA_TEMPLATES,
    _render_modsecurity_rule,
    _render_sigma_yaml,
    generate_defensive_rules,
    validate_sigma_rule,
)
from sentinel_dast.blueteam.log_analyzer import analyze_access_logs
from sentinel_dast.blueteam.purple_loop import evaluate_detection, format_markdown

ROOT = Path(__file__).resolve().parents[2]


def clf(path: str, status: int = 200, ip: str = "203.0.113.7", ua: str = "Mozilla/5.0") -> str:
    return f'{ip} - - [13/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"'


BENIGN = [
    "/",
    "/search?q=how+to+select+rows+from+a+table",
    "/search?q=select+user+settings",
    "/search?q=Ben%27s+and+Jerry%27s",
    "/search?q=rock+%27n%27+roll",
    "/products?id=42&sort=price-desc",
    "/blog/2026/12/what-is-new--part-2",
    "/docs/guide?section=templates&lang=en",
    "/api/v1/items?page=3&limit=50",
    "/static/app.min.js?v=1.2.3",
    "/account/orders?status=shipped&from=2026-01-01",
    "/search?q=c%2B%2B+templates",
    "/search?q=price+%3E+100",
    "/login?next=/account",
    "/login?returnUrl=%2Fdashboard",
]
SAME_SITE_REDIRECTS = [
    "/login?next=https://shop.example.com/cart",
    "/oauth/authorize?client_id=abc&redirect_uri=https://app.example.com/callback&state=xyz",
    "/logout?returnUrl=https://www.example.com/",
]
ATTACKS = {
    "sqli": "/item?id=%27%20AND%20EXTRACTVALUE(1,CONCAT(0x5c,(SELECT%20version())))--%20-",
    "xss": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
    "path_traversal": "/view?file=../../../../etc/passwd",
    "cmd_injection": "/ping?host=example.com;id",
    "ssti": "/hello?name=%7B%7B7*7%7D%7D",
    "open_redirect": "/go?next=https://evil.example.net/",
}


# ── Log analyzer signatures ───────────────────────────────────────────


def test_normal_traffic_raises_no_alerts():
    report = analyze_access_logs("\n".join(clf(p) for p in BENIGN))
    assert report["lines_parsed"] == len(BENIGN)
    assert report["alerts"] == [], [a["title"] for a in report["alerts"]]


def test_redirects_to_the_sites_own_hosts_are_not_alerts():
    log = "\n".join(clf(p) for p in SAME_SITE_REDIRECTS)
    assert analyze_access_logs(log, redirect_allow_hosts=["example.com"])["alerts"] == []
    # Without the allow-list an absolute URL in a redirect parameter is flagged, at low severity.
    alerts = analyze_access_logs(log)["alerts"]
    assert {a["category"] for a in alerts} == {"open_redirect"}
    assert {a["severity"] for a in alerts} == {"low"}


@pytest.mark.parametrize(("category", "path"), list(ATTACKS.items()))
def test_each_attack_category_is_detected(category, path):
    alerts = analyze_access_logs(clf(path), redirect_allow_hosts=["example.com"])["alerts"]
    assert category in {a["category"] for a in alerts}


# ── Sigma rules ───────────────────────────────────────────────────────


@pytest.mark.parametrize("key", sorted(_CATEGORY_SIGMA_TEMPLATES))
def test_every_generated_sigma_rule_is_valid(key):
    rule = _render_sigma_yaml(key, _CATEGORY_SIGMA_TEMPLATES[key], "lab")
    assert validate_sigma_rule(rule) == []


def test_quotes_in_keywords_are_escaped():
    import yaml

    rule = yaml.safe_load(_render_sigma_yaml("sqli", _CATEGORY_SIGMA_TEMPLATES["sqli"], "lab"))
    keywords = rule["detection"]["selection"]["cs-uri-query|contains"]
    assert "' AND " in keywords and "'--" in keywords


def test_generator_reports_validation():
    result = generate_defensive_rules([{"type": "ssti"}, {"title": "Open Redirect"}, {"type": "sql_injection"}])
    assert result["categories_covered"] == ["ssti", "open_redirect", "sqli"]
    assert all(rule["valid"] and rule["problems"] == [] for rule in result["sigma_rules"])
    assert "id:950107" in result["modsecurity_rules"] and "id:950108" in result["modsecurity_rules"]


@pytest.mark.parametrize(
    ("mutation", "problem"),
    [
        (("status: stable", "status: production"), "unknown status 'production'"),
        (("level: high", "level: severe"), "unknown level 'severe'"),
        (("condition: selection", "condition: selection and filter"), "undefined selection 'filter'"),
        (("    - attack.t1190", "    - Attack T1190"), "malformed tag"),
        (("cs-uri-query|contains:\n", "cs-uri-query|contains: [\n"), "not valid YAML"),
    ],
)
def test_validator_catches_broken_rules(mutation, problem):
    rule = _render_sigma_yaml("sqli", _CATEGORY_SIGMA_TEMPLATES["sqli"], "lab")
    old, new = mutation
    assert old in rule
    problems = validate_sigma_rule(rule.replace(old, new, 1))
    assert any(problem in p for p in problems), problems


def test_validator_requires_core_fields():
    problems = validate_sigma_rule("title: x\nid: not-a-uuid\n")
    assert "id is not a UUID" in problems
    assert "missing 'detection'" in problems and "missing 'logsource'" in problems
    assert validate_sigma_rule("- just\n- a list\n") == ["rule is not a mapping"]


# ── Purple loop ───────────────────────────────────────────────────────


def _finding(type_, payload, title=None):
    return {"type": type_, "title": title or type_, "evidence": {"payload": payload}}


def test_purple_loop_reports_detected_missed_and_unobservable():
    findings = [
        _finding("sql_injection", "' OR 1=1--"),
        _finding("ssti", "{{7*7}}"),
        _finding("graphql_introspection", "__schema"),  # no detector covers it
        _finding("cors_reflection_credentials", "https://evil.example"),
        {"type": "xss_reflected", "title": "XSS without payload", "evidence": {}},
        _finding("xss_reflected", "<svg/onload=alert(1)>"),  # never reached the log
    ]
    log = "\n".join(
        [
            clf("/item?id=%27%20OR%201%3D1--"),
            clf("/hello?name=%7B%7B7*7%7D%7D"),
            clf("/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D"),
            "garbage line that is not a log entry",
        ]
    )
    report = evaluate_detection(findings, log)
    by_type = {r.finding_type: r for r in report.results}

    sqli = by_type["sql_injection"]
    assert sqli.detected and sqli.log_analyzer and sqli.sigma and sqli.modsecurity
    assert sqli.category == "sqli" and sqli.matched_requests == 1
    assert by_type["ssti"].detected

    gap = by_type["graphql_introspection"]
    assert gap.matched_requests == 1 and not gap.detected
    assert "No detector covers" in gap.reason

    assert not by_type["cors_reflection_credentials"].observable

    summary = report.summary()
    assert summary == {
        "findings": 6,
        "observable": 3,
        "detected": 2,
        "missed": 1,
        "not_observable": 2,
        "no_log_match": 1,
        "detection_rate": 0.667,
        "by_layer": {"log_analyzer": 2, "sigma": 2, "modsecurity": 2},
    }
    assert [g.finding_type for g in report.gaps()] == ["graphql_introspection"]
    data = report.to_dict()
    assert data["results"][0]["detected"] is True
    md = format_markdown(report)
    assert "Detected 2 of 3 observable proven attacks (67%)" in md
    assert "| **no** | **no** | **no** |" in md


def test_purple_loop_with_nothing_observable():
    report = evaluate_detection([_finding("missing_header", "")], "")
    assert report.summary()["detection_rate"] is None
    assert "Detected 0 of 0" in format_markdown(report)


# ── Open redirect module ──────────────────────────────────────────────


class _Recorder:
    def __init__(self):
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return None


async def test_open_redirect_probe_disables_redirect_following():
    """It used to pass httpx's follow_redirects, which aiohttp rejects: every probe raised and was swallowed."""
    from sentinel_dast.core.config import Config
    from sentinel_dast.modules.open_redirect_scanner import OpenRedirectScanner

    recorder = _Recorder()
    scanner = OpenRedirectScanner(Config(), recorder)
    await scanner._test_redirect("https://t.test/go", "next", "https://evil.com", "Direct URL", "GET")
    url, kwargs = recorder.calls[0]
    assert url == "https://t.test/go?next=https://evil.com"
    assert kwargs == {"allow_redirects": False}


async def test_discovered_parameters_keep_their_order(monkeypatch):
    from sentinel_dast.core.config import Config
    from sentinel_dast.modules.open_redirect_scanner import OpenRedirectScanner

    scanner = OpenRedirectScanner(Config(), _Recorder())
    params = await scanner._discover_parameters("https://t.test/a?zeta=1&next=/home&alpha=2")
    assert params == ["zeta", "next", "alpha"]


# ── Benchmark harness ─────────────────────────────────────────────────


def _load_benchmark():
    spec = importlib.util.spec_from_file_location("sentinel_benchmark", ROOT / "scripts" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["sentinel_benchmark"] = module
    spec.loader.exec_module(module)
    return module


def test_benchmark_harness_runs_against_the_lab(tmp_path, capsys):
    bench = _load_benchmark()
    out_json = tmp_path / "bench.json"
    out_md = tmp_path / "bench.md"
    code = bench.main(
        [
            "--cases",
            "xss,headers",
            "--json",
            str(out_json),
            "--markdown",
            str(out_md),
            "--min-recall",
            "1.0",
            "--max-false-positives",
            "0",
        ]
    )
    assert code == 0, capsys.readouterr().out
    import json

    data = json.loads(out_json.read_text())
    assert data["summary"]["recall"] == 1.0 and data["summary"]["false_positives"] == 0
    assert data["purple"]["summary"]["detected"] >= 1
    text = out_md.read_text()
    assert "## Detection" in text and "## Purple loop" in text


def test_benchmark_rejects_unknown_cases():
    bench = _load_benchmark()
    with pytest.raises(SystemExit):
        bench.main(["--cases", "nope"])


# ── CLI and API ───────────────────────────────────────────────────────


def test_purple_cli(tmp_path):
    import json

    from click.testing import CliRunner

    from sentinel_dast.cli.purple_cli import findings_from_scan, main

    scan = {"results": [{"module": "sqli", "vulnerabilities": [_finding("sql_injection", "' OR 1=1--")]}]}
    (tmp_path / "scan.json").write_text(json.dumps(scan))
    (tmp_path / "access.log").write_text(clf("/item?id=%27%20OR%201%3D1--") + "\n")
    result = CliRunner().invoke(
        main,
        [
            "--scan",
            str(tmp_path / "scan.json"),
            "--log",
            str(tmp_path / "access.log"),
            "--json",
            str(tmp_path / "out.json"),
            "--markdown",
            str(tmp_path / "out.md"),
            "--fail-under",
            "1.0",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Detected 1 of 1" in result.output
    assert json.loads((tmp_path / "out.json").read_text())["summary"]["detected"] == 1

    (tmp_path / "access.log").write_text(clf("/graphql?query=%7B__schema%7D") + "\n")
    (tmp_path / "scan.json").write_text(json.dumps([_finding("graphql_introspection", "__schema")]))
    failing = CliRunner().invoke(
        main, ["--scan", str(tmp_path / "scan.json"), "--log", str(tmp_path / "access.log"), "--fail-under", "0.5"]
    )
    assert failing.exit_code == 1

    assert findings_from_scan({"vulnerabilities": [{"type": "x"}]}) == [{"type": "x"}]
    import click

    with pytest.raises(click.ClickException):
        findings_from_scan("nope")


def test_purple_api_endpoint(monkeypatch):
    import importlib

    from fastapi.testclient import TestClient

    from sentinel_dast.core.scan_repository import InMemoryScanStore

    web = importlib.import_module("sentinel_dast.web.app")
    store = InMemoryScanStore()
    store.save_scan("scan-1", {"results": [{"module": "ssti", "vulnerabilities": [_finding("ssti", "{{7*7}}")]}]})
    monkeypatch.setattr("sentinel_dast.core.scan_repository.get_persistent_scan_store", lambda: store)
    client = TestClient(web.app, base_url="http://127.0.0.1")
    log = clf("/hello?name=%7B%7B7*7%7D%7D")

    response = client.post("/api/v1/blueteam/purple/evaluate", json={"log_text": log, "scan_id": "scan-1"})
    assert response.status_code == 200, response.text
    assert response.json()["summary"]["detected"] == 1
    assert "Detected 1 of 1" in response.json()["markdown"]

    assert client.post("/api/v1/blueteam/purple/evaluate", json={"log_text": log, "scan_id": "nope"}).status_code == 404
    assert client.post("/api/v1/blueteam/purple/evaluate", json={"log_text": log}).status_code == 422

    analyzed = client.post(
        "/api/v1/blueteam/logs/analyze",
        json={"log_text": clf("/login?next=https://www.example.com/"), "redirect_allow_hosts": ["example.com"]},
    )
    assert analyzed.status_code == 200 and analyzed.json()["alerts"] == []


# ── Hostile log lines (ReDoS) ─────────────────────────────────────────

HOSTILE_PATHS = [
    "/?" + "a" * 20000,
    "/?" + "url" * 7000,
    "/?" + "next." * 5000 + "x",
    "/?q=" + "{{" * 8000,
    "/?q=${" + "a" * 20000,
    "/?q=#{" + "{" * 20000,
    "/?" + "&redirect" * 3000,
]


def test_hostile_lines_are_analysed_quickly():
    import re
    import time

    log = "\n".join(clf(p) for p in HOSTILE_PATHS)
    findings = [_finding("ssti", "{{" * 50), _finding("open_redirect", "https://evil.example")]

    started = time.perf_counter()
    analyze_access_logs(log)
    evaluate_detection(findings, log)
    for template in _CATEGORY_SIGMA_TEMPLATES.values():
        for path in HOSTILE_PATHS:
            re.search(template["modsec_rx"], path)
    assert time.perf_counter() - started < 3.0


def test_padding_does_not_hide_a_payload():
    padded = "/search?pad=" + "a" * 50000 + "&next=https://evil.example&q={{7*7}}"
    text = str(analyze_access_logs(clf(padded)))
    for expected in ("oversized_request", "open_redirect", "ssti"):
        assert expected in text


def test_long_parameter_name_still_triggers_redirect_rules():
    from sentinel_dast.blueteam.purple_loop import _modsec_hit

    path = "/go?" + "x" * 300 + "_callback_uri=https://evil.example"
    assert "open_redirect" in str(analyze_access_logs(clf(path)))
    assert _modsec_hit(path, "open_redirect")
    assert not _modsec_hit("/go?next=/account", "open_redirect")


def test_redirect_waf_rule_is_chained():
    rule = _render_modsecurity_rule("open_redirect", _CATEGORY_SIGMA_TEMPLATES["open_redirect"])
    assert 'SecRule ARGS "@rx' in rule and ",chain" in rule and "MATCHED_VARS_NAMES" in rule


def test_two_megabyte_line_is_linear():
    import time

    line = clf("/?" + "url" * 700_000)
    started = time.perf_counter()
    analyze_access_logs(line)
    evaluate_detection([_finding("open_redirect", "https://evil.example")], line)
    assert time.perf_counter() - started < 3.0
