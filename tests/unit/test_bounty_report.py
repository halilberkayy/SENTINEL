"""Bug bounty report drafts and the per-program duplicate ledger."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from sentinel_dast.core.programs import program_from_dict
from sentinel_dast.reporting.bounty_report import (
    Ledger,
    finding_id,
    findings_with_module,
    mask_secrets,
    render_draft,
    select_findings,
)

XSS = {
    "title": "Reflected XSS in q",
    "severity": "high",
    "type": "xss",
    "cwe_id": "CWE-79",
    "module": "xss_scanner",
    "description": "The q parameter is reflected without encoding.",
    "remediation": "Encode output for the HTML context.",
    "evidence": {
        "url": "https://shop.example.com/search",
        "parameter": "q",
        "payload": "<svg onload=alert(1)>",
        "method": "GET",
        "request": "curl -sS -X GET 'https://shop.example.com/search?q=x' -H 'Cookie: session=abc123' -H 'Authorization: Bearer eyJ.secret'",
    },
}
PROGRAM = program_from_dict(
    {
        "id": "shop",
        "name": "Shop",
        "platform": "bugcrowd",
        "scope": {"wildcards": ["*.example.com"]},
        "exclusions": ["legacy.example.com"],
    }
)


def test_hackerone_draft_has_the_form_fields_and_masks_credentials():
    draft = render_draft(XSS, platform="hackerone", program_name="Shop")
    for expected in (
        "**Asset:** https://shop.example.com/search",
        "**Weakness:** CWE-79",
        "CVSS 3.1",
        "## Steps to reproduce",
        "`q`",
        "<svg onload=alert(1)>",
        "## Impact",
        "## Suggested fix",
        f"`{finding_id(XSS)}`",
    ):
        assert expected in draft, expected
    assert "abc123" not in draft and "eyJ.secret" not in draft
    assert "Cookie: <redacted>" in draft and "Authorization: <redacted>" in draft
    assert "VRT" not in draft


def test_bugcrowd_draft_suggests_a_vrt_category():
    assert "**VRT (suggested):** Cross-Site Scripting (XSS)" in render_draft(XSS, platform="bugcrowd")


def test_mask_secrets_covers_cookie_flag():
    assert mask_secrets("curl -b 'sid=1; t=2' https://x") == "curl -b '<redacted>' https://x"


def test_selection_respects_scope_severity_confidence_and_ledger(tmp_path):
    ledger = Ledger("shop", tmp_path)
    out_of_scope = {**XSS, "title": "XSS on legacy", "evidence": {"url": "https://legacy.example.com/"}}
    low = {**XSS, "title": "Missing header", "severity": "low"}
    tentative = {**XSS, "title": "Maybe SQLi", "confidence": "tentative"}
    chosen, skipped = select_findings(
        [XSS, XSS, out_of_scope, low, tentative], allows=PROGRAM.allows, ledger=ledger, min_severity="medium"
    )
    assert [f["title"] for f in chosen] == ["Reflected XSS in q"], "duplicates in one scan collapse"
    reasons = {f["title"]: r for f, r in skipped}
    assert "excluded" in reasons["XSS on legacy"]
    assert reasons["Missing header"] == "below severity threshold"
    assert reasons["Maybe SQLi"].startswith("tentative")

    ledger.record(XSS)
    ledger.mark(finding_id(XSS), "submitted", "https://bugcrowd.com/submissions/1")
    chosen, skipped = select_findings([XSS], allows=PROGRAM.allows, ledger=ledger)
    assert chosen == [] and skipped[0][1] == "already in ledger (submitted)"
    ledger.record(XSS)  # a later scan finds it again: status stays "submitted"
    assert ledger.load()[finding_id(XSS)]["status"] == "submitted"


def test_ledger_rejects_unknown_status_and_id(tmp_path):
    ledger = Ledger("shop", tmp_path)
    ledger.record(XSS)
    with pytest.raises(ValueError):
        ledger.mark(finding_id(XSS), "paid")
    with pytest.raises(KeyError):
        ledger.mark("nope", "submitted")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_ledger_is_owner_only(tmp_path):
    ledger = Ledger("shop", tmp_path / "bounty")
    ledger.record(XSS)
    assert stat.S_IMODE(os.stat(ledger.path).st_mode) == 0o600


def test_findings_keep_their_module():
    scan = {"results": [{"module_name": "xss_scanner", "vulnerabilities": [{"title": "a"}]}]}
    assert findings_with_module(scan) == [{"title": "a", "module": "xss_scanner"}]


def test_cli_report_then_mark_then_rerun(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from sentinel_dast.cli.program_cli import program_cli
    from sentinel_dast.core.programs import ProgramStore

    monkeypatch.chdir(tmp_path)
    ProgramStore().save(PROGRAM)
    (tmp_path / "scan.json").write_text(
        json.dumps({"results": [{"module_name": "xss_scanner", "vulnerabilities": [XSS]}]})
    )
    runner = CliRunner()

    first = runner.invoke(program_cli, ["report", "shop", "--scan", "scan.json"])
    assert first.exit_code == 0, first.output
    key = finding_id({**XSS, "module": "xss_scanner"})
    draft = tmp_path / "output" / "bounty" / "shop" / "drafts" / f"{key}.md"
    assert draft.is_file() and "VRT (suggested)" in draft.read_text()

    marked = runner.invoke(program_cli, ["mark", "shop", key, "--status", "duplicate", "--link", "https://x/1"])
    assert marked.exit_code == 0 and "duplicate" in marked.output

    again = runner.invoke(program_cli, ["report", "shop", "--scan", "scan.json"])
    assert "0 draft(s)" in again.output and "already in ledger" in again.output
    listing = runner.invoke(program_cli, ["ledger", "shop"])
    assert key in listing.output and "duplicate" in listing.output


@pytest.mark.parametrize(
    "text,secret",
    [
        ("curl -H 'Proxy-Authorization: Basic dXNlcjpwYXNz' https://x", "dXNlcjpwYXNz"),
        ('curl --header "X-CSRF-Token: csrf-value-1" https://x', "csrf-value-1"),
        ("curl -H 'X-Session-Id: s-99' https://x", "s-99"),
        ("curl -u admin:hunter2 https://x", "hunter2"),
        ("curl --cookie sid=abc https://x", "sid=abc"),
        ("curl 'https://x/cb?access_token=tok-1&q=1'", "tok-1"),
        ("GET /a?api_key=k-2 HTTP/1.1\nHost: x\nAuthorization: Bearer b-3\nCookie: c=4", "b-3"),
        ("curl --data 'password=hunter2&user=a' https://x/login", "hunter2"),
        ('curl --data-urlencode "token=t-5" https://x', "t-5"),
        ("""curl --data-raw '{"user": "a", "password": "p\\"w-6"}' https://x""", "w-6"),
        ("password=first-7&q=1", "first-7"),
        ('{"api_key": 98765, "q": 1}', "98765"),
        ('{"token": null}', "null"),
        ('{"secret": {"nested": "inner-8"}, "q": 1}', "inner-8"),
        ('{"credentials": ["arr-9", "x"]}', "arr-9"),
        ('curl --data "{\\"user\\":\\"a\\",\\"password\\":\\"esc-10\\"}" https://x', "esc-10"),
    ],
)
def test_credentials_are_masked_by_name(text, secret):
    assert secret not in mask_secrets(text)


def test_non_secret_values_survive_masking():
    text = (
        "curl -H 'Accept: text/html' 'https://x/search?q=<svg>&page=2' --data 'user=alice'"
        """ --data-raw '{"name": "Alice"}'\nHost: shop.example.com"""
    )
    assert mask_secrets(text) == text


def test_json_masking_keeps_the_rest_of_the_document():
    masked = mask_secrets('{"user": "alice", "password": "p\\"w", "items": [1, 2], "api_key": 7}')
    assert masked == '{"user": "alice", "password": "<redacted>", "items": [1, 2], "api_key": <redacted>}'


def test_escaped_json_quote_inside_a_shell_argument_does_not_end_the_value():
    # JSON value  pa"ss-11  written in a double-quoted shell argument.
    command = r'curl --data "{\"password\":\"pa\\\"ss-11\",\"user\":\"bob\"}" https://x/login'
    masked = mask_secrets(command)
    assert "ss-11" not in masked and "pa" not in masked.split("password")[1].split("user")[0]
    assert r"\"user\":\"bob\"" in masked and masked.endswith("https://x/login")


def test_unterminated_escaped_value_is_masked_to_the_end():
    assert "leak" not in mask_secrets(r'curl --data "{\"token\":\"abc leak')
