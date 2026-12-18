"""Scheduled scans that alert only on new findings."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from sentinel_dast.core import monitor
from sentinel_dast.core.monitor import baseline_path, parse_interval, run_cycle

URL = "https://app.example.com"
XSS = {"title": "Reflected XSS in q", "severity": "high", "cwe_id": "CWE-79", "evidence": {"url": f"{URL}/s"}}
CSP = {"title": "Missing CSP", "severity": "low", "evidence": {"url": URL}}
SQLI = {"title": "SQL injection in id", "severity": "critical", "cwe_id": "CWE-89", "evidence": {"url": f"{URL}/i"}}


def _scans(*runs):
    queue = list(runs)

    async def scan(url):
        return [{"module_name": "m", "vulnerabilities": queue.pop(0)}]

    return scan


@pytest.fixture
def sent(monkeypatch):
    for name in ("SENTINEL_SPLUNK_HEC_URL", "SENTINEL_ELASTIC_URL", "SENTINEL_SIEM_JSONL"):
        monkeypatch.delenv(name, raising=False)
    calls = []

    async def fake_dispatch(alerts, scan_id=None):
        calls.append(alerts)
        return {"alerts": len(alerts), "webhook": "not configured", "incidents": 0}

    monkeypatch.setattr(monitor, "dispatch_alerts", fake_dispatch)
    return calls


async def test_first_run_records_a_baseline_without_alerting(tmp_path, sent):
    outcome = await run_cycle(_scans([XSS, CSP]), URL, tmp_path)
    assert outcome["first_run"] and outcome["alerts"] == 0 and sent == []
    assert baseline_path(tmp_path, URL).is_file()


async def test_only_new_findings_above_threshold_alert(tmp_path, sent):
    scan = _scans([XSS], [XSS, SQLI, CSP], [SQLI])
    await run_cycle(scan, URL, tmp_path)

    second = await run_cycle(scan, URL, tmp_path, min_severity="medium")
    assert [f["title"] for f in second["new"]] == ["SQL injection in id"]
    assert second["new_below_threshold"] == 1  # the low CSP finding
    assert second["trend"] == "regressed"
    assert [(a.category, a.severity, a.title) for a in sent[0]] == [("regression", "critical", "SQL injection in id")]

    third = await run_cycle(scan, URL, tmp_path)
    assert third["new"] == [] and len(sent) == 1, "a persisting finding must not alert again"
    assert {f["title"] for f in third["resolved"]} == {"Reflected XSS in q", "Missing CSP"}


async def test_unchanged_target_never_alerts(tmp_path, sent):
    scan = _scans([XSS], [XSS], [XSS])
    for _ in range(3):
        outcome = await run_cycle(scan, URL, tmp_path)
    assert outcome["trend"] == "unchanged" and sent == []


async def test_corrupt_baseline_is_treated_as_first_run(tmp_path, sent):
    baseline_path(tmp_path, URL).write_text("{not json")
    outcome = await run_cycle(_scans([SQLI]), URL, tmp_path)
    assert outcome["first_run"] and sent == []
    assert json.loads(baseline_path(tmp_path, URL).read_text())["url"] == URL


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
async def test_baseline_is_owner_only(tmp_path, sent):
    await run_cycle(_scans([XSS]), URL, tmp_path / "state")
    assert stat.S_IMODE(os.stat(baseline_path(tmp_path / "state", URL)).st_mode) == 0o600


def test_baselines_are_per_target(tmp_path):
    assert baseline_path(tmp_path, URL) != baseline_path(tmp_path, URL + "/other")


@pytest.mark.parametrize("text,seconds", [("30m", 1800), ("6h", 21600), ("1d", 86400), (" 5M ", 300)])
def test_interval_parsing(text, seconds):
    assert parse_interval(text) == seconds


@pytest.mark.parametrize("text", ["", "10", "1m", "2w", "h6"])
def test_bad_intervals_are_refused(text):
    with pytest.raises(ValueError):
        parse_interval(text)


def test_cli_fail_on_new_exit_code(tmp_path, monkeypatch, sent):
    from click.testing import CliRunner

    from sentinel_dast.cli import monitor_cli

    scan = _scans([XSS], [XSS, SQLI])
    monkeypatch.setattr(monitor_cli, "_make_scan", lambda *a: scan)
    args = ["--url", URL, "--state-dir", str(tmp_path), "--fail-on-new"]
    first = CliRunner().invoke(monitor_cli.main, args)
    assert first.exit_code == 0 and "Baseline recorded" in first.output
    second = CliRunner().invoke(monitor_cli.main, args)
    assert second.exit_code == 3 and "NEW" in second.output and "SQL injection" in second.output


def test_cli_rejects_short_interval():
    from click.testing import CliRunner

    from sentinel_dast.cli.monitor_cli import main

    outcome = CliRunner().invoke(main, ["--url", URL, "--every", "1m"])
    assert outcome.exit_code == 2 and "at least 5m" in outcome.output


async def test_siem_events_mark_what_is_new_since_the_last_run(tmp_path, sent, monkeypatch):
    sink = tmp_path / "findings.jsonl"
    monkeypatch.setenv("SENTINEL_SIEM_JSONL", str(sink))
    scan = _scans([XSS], [XSS, SQLI])
    await run_cycle(scan, URL, tmp_path / "state")
    first = [json.loads(line) for line in sink.read_text().splitlines()]
    assert "monitor" not in first[0]["sentinel"], "a first run has nothing to compare with"

    sink.write_text("")
    await run_cycle(scan, URL, tmp_path / "state")
    marks = {
        e["vulnerability"]["description"]: e["sentinel"]["monitor"]
        for e in map(json.loads, sink.read_text().splitlines())
    }
    assert marks == {"Reflected XSS in q": "seen", "SQL injection in id": "new"}
