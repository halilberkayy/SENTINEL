"""Form login before a scan, against the benchmark lab's CSRF-protected login."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from sentinel_dast.core.config import Config
from sentinel_dast.core.http_client import HTTPClient
from sentinel_dast.core.login import FormLogin, LoginFailed, parse_login_fields, perform_form_login

ROOT = Path(__file__).resolve().parents[2]


def _bench():
    if "sentinel_benchmark" in sys.modules:
        return sys.modules["sentinel_benchmark"]
    spec = importlib.util.spec_from_file_location("sentinel_benchmark", ROOT / "scripts" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["sentinel_benchmark"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def lab():
    with _bench().LabServer() as server:
        yield server.base


async def _client(base: str) -> HTTPClient:
    client = HTTPClient(Config().network)
    client.bind_scope(base, [])
    await client.start()
    return client


ALICE = {"username": "alice", "password": "alice-lab-pass"}


async def test_login_carries_csrf_token_and_attaches_session(lab):
    client = await _client(lab)
    try:
        cookies = await perform_form_login(
            client, FormLogin(url=f"{lab}/login", fields=ALICE, success_text="Signed in as alice")
        )
        assert "lab_session" in cookies
        account = await client.get(f"{lab}/account", allow_redirects=False)
        assert "Signed in as alice" in await account.text()
    finally:
        await client.close()


async def test_wrong_password_with_marker_fails_even_though_status_is_200(lab):
    client = await _client(lab)
    try:
        with pytest.raises(LoginFailed, match="marker"):
            await perform_form_login(
                client,
                FormLogin(url=f"{lab}/login", fields={**ALICE, "password": "nope"}, success_text="Signed in"),
            )
    finally:
        await client.close()


async def test_wrong_password_without_marker_fails_on_missing_cookie(lab):
    client = await _client(lab)
    try:
        with pytest.raises(LoginFailed, match="no cookie"):
            await perform_form_login(client, FormLogin(url=f"{lab}/login", fields={**ALICE, "password": "nope"}))
    finally:
        await client.close()


async def test_login_url_outside_scope_is_refused(lab):
    client = await _client(lab)
    try:
        with pytest.raises(LoginFailed, match="outside the scan scope"):
            await perform_form_login(client, FormLogin(url="https://elsewhere.example/login", fields=ALICE))
    finally:
        await client.close()


async def test_engine_logs_in_before_modules_run(lab, tmp_path):
    from sentinel_dast.core.scanner_engine import ScannerEngine

    bench = _bench()
    engine = ScannerEngine(Config(), license_manager=bench._lab_license(tmp_path))
    engine.config.validate_target = lambda url: url.startswith(lab)
    engine.form_login = FormLogin(url=f"{lab}/login", fields=ALICE, success_text="Signed in as alice")
    await engine.scan_target(f"{lab}/account", ["headers_scanner"])
    assert "lab_session" in engine.http_client.get_auth_cookies()


async def test_engine_aborts_when_login_fails(lab, tmp_path):
    from sentinel_dast.core.scanner_engine import ScannerEngine

    bench = _bench()
    engine = ScannerEngine(Config(), license_manager=bench._lab_license(tmp_path))
    engine.config.validate_target = lambda url: url.startswith(lab)
    engine.form_login = FormLogin(url=f"{lab}/login", fields={**ALICE, "password": "x"}, success_text="Signed in")
    with pytest.raises(LoginFailed):
        await engine.scan_target(f"{lab}/account", ["headers_scanner"])


def test_login_fields_read_env(monkeypatch):
    monkeypatch.setenv("LAB_PASSWORD", "from-env")
    assert parse_login_fields(["username=alice", "password=env:LAB_PASSWORD"]) == {
        "username": "alice",
        "password": "from-env",
    }


@pytest.mark.parametrize("bad", [["nopair"], ["=value"], ["password=env:SENTINEL_TEST_UNSET_VAR"]])
def test_login_fields_reject_bad_input(bad, monkeypatch):
    monkeypatch.delenv("SENTINEL_TEST_UNSET_VAR", raising=False)
    with pytest.raises(ValueError):
        parse_login_fields(bad)


# ── Two-role BOLA check ───────────────────────────────────────────────

BOB = {"username": "bob", "password": "bob-lab-pass"}


def _two_role_engine(lab, tmp_path, *, alt_fields=BOB):
    from sentinel_dast.core.scanner_engine import ScannerEngine

    engine = ScannerEngine(Config(), license_manager=_bench()._lab_license(tmp_path))
    engine.config.validate_target = lambda url: url.startswith(lab)
    engine.form_login = FormLogin(url=f"{lab}/login", fields=ALICE, success_text="Signed in as alice")
    if alt_fields is not None:
        engine.alt_login = FormLogin(url=f"{lab}/login", fields=alt_fields, success_text="Signed in as")
    return engine


def _bola(results):
    return next(r for r in results if r.module_name == "bola_scanner")


async def test_bola_finds_invoice_readable_by_second_account(lab, tmp_path):
    engine = _two_role_engine(lab, tmp_path)
    result = _bola(await engine.scan_target(f"{lab}/account", ["bola_scanner"]))
    assert result.status == "Vulnerable", result.details
    finding = result.vulnerabilities[0]
    evidence = finding["evidence"] if isinstance(finding, dict) else finding.evidence
    assert "/vuln/invoice" in evidence["url"] and evidence["value"] == "1001"
    assert evidence["anonymous_status"] == 401 and evidence["second_account_status"] == 200


async def test_bola_is_clean_when_ownership_is_checked(lab, tmp_path):
    engine = _two_role_engine(lab, tmp_path)
    result = _bola(await engine.scan_target(f"{lab}/safe/invoice?id=1001", ["bola_scanner"]))
    assert result.status == "Clean", result.details


async def test_bola_object_target_is_not_mistaken_for_same_account(lab, tmp_path):
    engine = _two_role_engine(lab, tmp_path)
    result = _bola(await engine.scan_target(f"{lab}/vuln/invoice?id=1001", ["bola_scanner"]))
    assert result.status == "Vulnerable", result.details


async def test_bola_flags_one_account_twice_as_unreliable(lab, tmp_path):
    engine = _two_role_engine(lab, tmp_path, alt_fields=ALICE)
    result = _bola(await engine.scan_target(f"{lab}/account", ["bola_scanner"]))
    assert result.status == "Unreliable", result.details


async def test_bola_skips_without_second_identity(lab, tmp_path):
    engine = _two_role_engine(lab, tmp_path, alt_fields=None)
    result = _bola(await engine.scan_target(f"{lab}/account", ["bola_scanner"]))
    assert result.status == "Skipped"


def test_cli_alt_login_needs_login_url():
    from click.testing import CliRunner

    from sentinel_dast.cli.commands import main

    outcome = CliRunner().invoke(
        main, ["--url", "https://example.com", "--no-interactive", "--alt-login-field", "username=bob"]
    )
    assert outcome.exit_code == 1
    assert "--alt-login-field needs --login-url" in outcome.output
