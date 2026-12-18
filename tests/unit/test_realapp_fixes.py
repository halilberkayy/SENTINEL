"""Fixes found by scripts/realapp_check.py against OWASP Juice Shop and DVWA."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from sentinel_dast.core.injection import _parse_forms, points_from_forms
from sentinel_dast.modules.base_scanner import _with_param, response_text
from sentinel_dast.modules.directory_scanner import CONTENT_SIGNATURES
from sentinel_dast.modules.open_redirect_scanner import OpenRedirectScanner


# ── Parameter replacement ──────────────────────────────────────────────
@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://h/r?to=https://a/b&x=1", "http://h/r?to=EVIL&x=1"),
        ("http://h/r?x=1", "http://h/r?x=1&to=EVIL"),
        ("http://h/r", "http://h/r?to=EVIL"),
        ("http://h/r?to=1&to=2#frag", "http://h/r?to=EVIL#frag"),
        ("http://h/r?top=1", "http://h/r?top=1&to=EVIL"),
    ],
)
def test_payload_replaces_the_parameter_instead_of_adding_a_second_copy(url, expected):
    # ?to=a&to=EVIL: Flask reads "a", Express builds an array and answers 500.
    assert _with_param(url, "to", "EVIL") == expected


# ── Forms ──────────────────────────────────────────────────────────────
DVWA_EXEC = """
<form name="ping" action="#" method="post">
  <p>Enter an IP address:
    <input type="text" name="ip" size="30">
    <input type="submit" name="Submit" value="Submit">
  </p>
</form>
"""


def test_the_submit_button_is_sent_but_never_injected():
    points = points_from_forms(DVWA_EXEC, "http://dvwa/vulnerabilities/exec/")
    assert [p.name for p in points] == ["ip"], "the button is not an injection point"
    body = points[0].with_payload(";id").kwargs()["data"]
    assert body == {"ip": ";id", "Submit": "Submit"}, "PHP checks isset($_POST['Submit'])"


def test_only_the_first_named_submit_is_sent():
    html = '<form method="post"><input name="q"><button name="save" value="1">Save</button><input type="submit" name="delete" value="Delete"></form>'
    assert _parse_forms(html, "http://h/")[0]["submit"] == {"save": "1"}


# ── Open redirect allow-list bypass ────────────────────────────────────
def test_allowlist_payloads_are_built_from_an_absolute_url_only():
    built = OpenRedirectScanner._allowlist_payloads("https://github.com/juice-shop/juice-shop")
    assert [b["payload"] for b in built] == [
        "https://evil.com/?r=https://github.com/juice-shop/juice-shop",
        "https://evil.com/#https://github.com/juice-shop/juice-shop",
        "https://github.com.evil.com/juice-shop/juice-shop",
        "https://github.com@evil.com/juice-shop/juice-shop",
    ]
    assert OpenRedirectScanner._allowlist_payloads("/account") == []
    assert OpenRedirectScanner._allowlist_payloads("") == []


# ── Content signatures ─────────────────────────────────────────────────
def _signature(body: str) -> str | None:
    return next((vtype for pattern, vtype, *_ in CONTENT_SIGNATURES if pattern.search(body)), None)


@pytest.mark.parametrize(
    "body, expected",
    [
        ("<html><head><title>listing directory /ftp</title>", "directory_listing"),
        ("<title>Index of /backup</title>", "directory_listing"),
        (
            "# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 3",
            "exposed_metrics",
        ),
        ("ref: refs/heads/main\n", "information_disclosure"),
        ("<!doctype html><title>Shop</title><p>Index of products</p>", None),
        ("# HELP is on the way", None),
        ("<p>ref: refs/heads/main is the default branch</p>", None),
    ],
)
def test_content_signatures_need_the_real_format(body, expected):
    assert _signature(body) == expected


# ── Response bodies ────────────────────────────────────────────────────
async def test_response_text_awaits_the_coroutine_method():
    class Response:
        async def text(self, errors="strict"):
            return "at next (/app/node_modules/express/lib/router/index.js:280:10)"

    assert "index.js:280" in await response_text(Response())
    assert await response_text(SimpleNamespace(text="plain")) == "plain"
    assert await response_text(object()) == ""


async def test_error_disclosure_reads_error_responses_only():
    from sentinel_dast.modules.exception_scanner import ExceptionScanner

    class Response:
        def __init__(self, status: int, body: str):
            self.status, self._body = status, body

        async def text(self, errors="strict"):
            return self._body

    stack = "Error: Unexpected path\n    at next (/juice-shop/node_modules/express/lib/router/index.js:280:10)"

    class Client:
        async def get(self, url, params=None):
            # Every ordinary page carries an inline token; only the unknown route errors.
            if "sentinel-unknown-route" in url:
                return Response(500, stack)
            return Response(200, 'var config = { token: "abc123" };')

        async def post(self, url, data=None):
            return Response(200, "ok")

    scanner = ExceptionScanner(SimpleNamespace(), Client())
    scanner.vulnerabilities = []
    await scanner._test_error_disclosure("http://shop/")
    titles = {v["title"] for v in scanner.vulnerabilities}
    assert "Sensitive Stack Trace in Error Response" in titles
    assert not any("Credentials" in t for t in titles), "a 200 page is not an error response"


# ── CSRF ───────────────────────────────────────────────────────────────
DVWA_CSRF = """
<form action="#" method="GET">
  New password:<br /><input type="password" AUTOCOMPLETE="off" name="password_new"><br />
  Confirm new password:<br /><input type="password" AUTOCOMPLETE="off" name="password_conf"><br />
  <input type="submit" value="Change" name="Change">
</form>
"""


async def _csrf(html: str):
    from sentinel_dast.modules.csrf_scanner import CsrfScanner

    class Response:
        cookies: dict = {}

        async def text(self):
            return html

    class Client:
        async def get(self, url):
            return Response()

    scanner = CsrfScanner(SimpleNamespace(), Client())
    return (await scanner.scan("http://dvwa/vulnerabilities/csrf/"))["vulnerabilities"]


async def test_a_get_form_that_changes_the_password_is_csrf():
    found = await _csrf(DVWA_CSRF)
    assert [v["type"] for v in found] == ["csrf"] and found[0]["evidence"]["method"] == "GET"


@pytest.mark.parametrize(
    "html",
    [
        '<form method="get" action="/search"><input name="q"><input type="submit" value="Go"></form>',
        DVWA_CSRF.replace('name="Change">', 'name="Change"><input type="hidden" name="user_token" value="x">'),
    ],
)
async def test_search_forms_and_token_protected_forms_are_not_csrf(html):
    assert await _csrf(html) == []
