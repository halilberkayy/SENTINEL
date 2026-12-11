"""SQL injection engine tests: one per oracle, plus the false-positive guards."""

import json

import pytest

from sentinel_dast.core.config import Config
from sentinel_dast.modules.sqli_scanner import SQLIScanner


class MockResponse:
    """Mock HTTP response for testing."""

    def __init__(self, status=200, content="", headers=None):
        self.status = status
        self._content = content
        self.headers = headers or {}

    async def text(self):
        return self._content

    async def json(self):
        return json.loads(self._content)


class MockHTTPClient:
    """Request-recording client that delegates to an app function."""

    def __init__(self, app=None, responses=None):
        self.app = app
        self.responses = responses or {}
        self.calls = []
        self.cookie_jar = None

    async def get(self, url, params=None, headers=None, **kwargs):
        self.calls.append(("GET", url, params or {}))
        if self.app:
            return self.app(url, params or {})
        return self.responses.get(url, self.responses.get("default", MockResponse(404)))

    async def post(self, url, data=None, json=None, headers=None, **kwargs):
        self.calls.append(("POST", url, data or json))
        if self.app:
            return self.app(url, data or {})
        return self.responses.get(url, self.responses.get("default", MockResponse(404)))

    async def put(self, url, **kwargs):
        return self.responses.get(url, self.responses.get("default", MockResponse(404)))


def make_scanner(app, waf_bypass: bool = False) -> SQLIScanner:
    config = Config()
    config.scanner.enable_waf_bypass = waf_bypass
    return SQLIScanner(config, MockHTTPClient(app=app))


def injectable_app(error_body: str | None = None, columns: int = 2):
    """Fake app whose `q` input is genuinely injectable."""
    rows = "<tr><td>1</td><td>Widget</td></tr>"

    shell = "<form action='/search'><input name='q'></form>"

    def app(url, params):
        q = str(params.get("q", ""))
        if "SELECT" in q.upper() and "UNION" in q.upper():
            selected = q.upper().split("SELECT", 1)[1]
            count = selected.count("NULL") + (1 if "sentrnl" in q else 0)
            if error_body is not None and count != columns:
                return MockResponse(500, error_body)
            body = "sentrnl" if "sentrnl" in q else ""
            return MockResponse(200, f"{shell}<table><tr><td>{body}</td><td>x</td></tr></table>")
        squeezed = q.replace(" ", "")
        if "1=2" in squeezed or "1'='2" in squeezed:
            rows_out = ""
        else:
            rows_out = rows
        return MockResponse(200, f"{shell}<table>{rows_out}</table>")

    return app


def escaped_app(url, params):
    """Quotes are escaped: nothing is injectable."""
    return MockResponse(200, "<form action='/search'><input name='q'></form><p>safe</p>")


class TestSQLIScanner:
    def test_initialization(self):
        scanner = make_scanner(escaped_app)
        assert scanner.name == "SQLIScanner"
        assert scanner.version == "4.0.0"
        assert "Boolean differential SQLi" in scanner.capabilities

    def test_context_families(self):
        from sentinel_dast.core.injection import InjectionPoint

        point = InjectionPoint(name="q", location="query", method="GET", url="https://x.test/", query={"q": "1"})
        families = SQLIScanner._contexts(point)
        assert "numeric" in families and "string_single_quote" in families

    @pytest.mark.asyncio
    async def test_no_inputs_is_clean(self):
        scanner = make_scanner(escaped_app)
        result = await scanner.scan("http://example.com/")
        assert result["status"] in {"Clean", "Unreliable"}

    @pytest.mark.asyncio
    async def test_error_based_needs_a_new_error(self):
        def error_app(url, params):
            q = str(params.get("q", ""))
            shell = "<form action='/search'><input name='q'></form>"
            if "'" in q and "1=1" not in q.replace(" ", "") and "1=2" not in q.replace(" ", ""):
                return MockResponse(500, f"{shell}<pre>Fatal error: SQLSTATE[42000]: Syntax error near ''</pre>")
            return MockResponse(200, f"{shell}<table><tr><td>1</td></tr></table>")

        scanner = make_scanner(error_app)
        result = await scanner.scan("https://shop.test/search?q=widget")
        titles = [v["title"] for v in result["vulnerabilities"]]
        assert any("Error-based" in title for title in titles), titles
        error_finding = next(v for v in result["vulnerabilities"] if "Error-based" in v["title"])
        assert error_finding["evidence"]["db_error"]

    @pytest.mark.asyncio
    async def test_error_already_in_baseline_is_not_a_finding(self):
        """A stack-trace footer on every page must not become injection proof."""
        scanner = make_scanner(baseline_error_app)
        result = await scanner.scan("https://shop.test/search?q=widget")
        assert not [v for v in result["vulnerabilities"] if "Error-based" in v["title"]]

    @pytest.mark.asyncio
    async def test_boolean_pair_proves_injection(self):
        scanner = make_scanner(injectable_app())
        result = await scanner.scan("https://shop.test/search?q=widget")
        boolean = [v for v in result["vulnerabilities"] if v["type"] == "sqli_blind"]
        assert boolean, result["vulnerabilities"]
        evidence = boolean[0]["evidence"]
        assert evidence["false_payload"] != evidence["payload"]
        assert evidence["similarity"]["gap_false"] > evidence["similarity"]["gap_true"]

    @pytest.mark.asyncio
    async def test_union_confirms_with_marker(self):
        error = "The used SELECT statements have a different number of columns"
        scanner = make_scanner(injectable_app(error_body=error, columns=2))
        result = await scanner.scan("https://shop.test/search?q=widget")
        union = [v for v in result["vulnerabilities"] if "UNION" in v["title"]]
        assert union, [v["title"] for v in result["vulnerabilities"]]
        assert union[0]["evidence"]["columns"] == 2

    @pytest.mark.asyncio
    async def test_static_page_text_is_not_reflection(self):
        def app(url, params):
            return MockResponse(200, "<table>root:</table><form action='/s'><input name='q'></form>")

        scanner = make_scanner(app)
        result = await scanner.scan("https://shop.test/search?q=widget")
        assert result["status"] in {"Clean", "Vulnerable"}
        for finding in result["vulnerabilities"]:
            assert finding["evidence"].get("oracle") != "marker_reflection" or finding["type"] != "sqli_blind"


def baseline_error_app(url, params):
    q = str(params.get("q", ""))
    footer = "<footer>Warning: mysqli_fetch_assoc() expects parameter 1 to be mysqli_result</footer>"
    if "'" in q:
        return MockResponse(200, f"<table>{footer}</table>")
    return MockResponse(200, f"<form action='/s'><input name='q'></form>{footer}")
