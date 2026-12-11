"""Engine-level tests for XSS, command injection, LFI, SSRF, XXE, SSTI, NoSQL, CRLF, MA."""

from __future__ import annotations

import html
import json

import pytest

from sentinel_dast.core.config import Config
from sentinel_dast.modules.command_injection_scanner import CommandInjectionScanner
from sentinel_dast.modules.crlf_scanner import CRLFScanner
from sentinel_dast.modules.lfi_rfi_scanner import LfiRfiScanner
from sentinel_dast.modules.mass_assignment_scanner import MassAssignmentScanner
from sentinel_dast.modules.nosqli_scanner import NoSQLInjectionScanner
from sentinel_dast.modules.ssrf_scanner import SSRFScanner
from sentinel_dast.modules.ssti_scanner import SSTIScanner
from sentinel_dast.modules.xss_scanner import XSSScanner
from sentinel_dast.modules.xxe_scanner import XXEScanner


class Resp:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    async def text(self):
        return self._body


def config() -> Config:
    cfg = Config()
    cfg.scanner.enable_waf_bypass = False
    return cfg


class TestXSSEngine:
    @pytest.mark.asyncio
    async def test_raw_reflection_is_reported(self):
        def app(url, params):
            q = params.get("q", "")
            if not q:
                return Resp(200, "<form action='/s'><input name='q'></form>")
            return Resp(200, f"<form action='/s'><input name='q'></form><p>{q}</p>")

        client = _Client(app)
        result = await XSSScanner(config(), client).scan("https://x.test/s?q=hi")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["confidence"] == "firm"

    @pytest.mark.asyncio
    async def test_escaped_reflection_is_clean(self):
        def app(url, params):
            q = params.get("q", "")
            if not q:
                return Resp(200, "<form action='/s'><input name='q'></form>")
            return Resp(200, f"<p>{html.escape(q)}</p>")

        result = await XSSScanner(config(), _Client(app)).scan("https://x.test/s?q=hi")
        assert result["status"] == "Clean"

    @pytest.mark.asyncio
    async def test_no_markup_reflection_is_clean(self):
        def app(url, params):
            return Resp(200, "<form action='/s'><input name='q'></form><p>hello</p>")

        result = await XSSScanner(config(), _Client(app)).scan("https://x.test/s?q=hi")
        assert result["status"] == "Clean"


class TestCommandInjectionEngine:
    @pytest.mark.asyncio
    async def test_output_reflection_is_proven(self):
        def app(url, params):
            host = params.get("host", "")
            if "id" in host:
                return Resp(200, "<pre>uid=33(www-data) gid=33(www-data)</pre>")
            return Resp(200, "<form action='/ping'><input name='host'></form>")

        result = await CommandInjectionScanner(config(), _Client(app)).scan("https://t.test/ping?host=1.1.1.1")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["type"] == "cmd_injection"

    @pytest.mark.asyncio
    async def test_generic_word_in_page_is_not_proof(self):
        """The old module matched "root" anywhere; a page that says "root" is not injectable."""

        def app(url, params):
            return Resp(200, "<form action='/ping'><input name='host'></form><p>root folder</p>")

        result = await CommandInjectionScanner(config(), _Client(app)).scan("https://t.test/ping?host=1.1.1.1")
        assert result["status"] == "Clean"


class TestLFLEngine:
    @pytest.mark.asyncio
    async def test_passwd_traversal_is_proven_once(self):
        def app(url, params):
            value = params.get("file", "")
            if "passwd" in value:
                return Resp(200, "<pre>root:x:0:0:root:/root:/bin/bash</pre>")
            return Resp(200, "<form action='/view'><input name='file'></form>")

        result = await LfiRfiScanner(config(), _Client(app)).scan("https://t.test/view?file=a")
        assert result["status"] == "Vulnerable"
        assert len(result["vulnerabilities"]) == 1  # deduped across duplicate vectors

    @pytest.mark.asyncio
    async def test_word_root_in_page_is_not_proof(self):
        def app(url, params):
            return Resp(200, "<form action='/view'><input name='file'></form><p>root level</p>")

        result = await LfiRfiScanner(config(), _Client(app)).scan("https://t.test/view?file=a")
        assert result["status"] == "Clean"


class TestSSRFEngine:
    @pytest.mark.asyncio
    async def test_metadata_document_is_proven(self):
        def app(url, params):
            value = params.get("url", "")
            if "169.254.169.254/latest/meta-data" in value and "token" not in value:
                return Resp(200, "ami-id\ninstance-id\nsecurity-groups\n")
            return Resp(200, "<form action='/f'><input name='url'></form>")

        result = await SSRFScanner(config(), _Client(app)).scan("https://t.test/f?url=http://x")
        assert result["status"] == "Vulnerable"
        assert "SSRF" in result["vulnerabilities"][0]["title"]

    @pytest.mark.asyncio
    async def test_oob_callback_is_proven(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_OOB_BASE_URL", "https://cb.test")
        import sentinel_dast.modules.ssrf_scanner as module
        from sentinel_dast.core.oob import session_for as real_session_for

        holder = {}

        def factory(*args, **kwargs):
            holder["session"] = real_session_for(*args, **kwargs)
            return holder["session"]

        monkeypatch.setattr(module, "session_for", factory)

        def app(url, params):
            value = params.get("url", "")
            if "cb.test/oob/" in value and holder.get("session"):
                token = value.split("/oob/")[1].split("/")[0]
                holder["session"].record(token, source_ip="203.0.113.9")
            return Resp(200, "<p>fetched</p>")

        result = await SSRFScanner(config(), _Client(app)).scan("https://t.test/f?url=http://x")
        assert result["status"] == "Vulnerable"
        finding = result["vulnerabilities"][0]
        assert finding["evidence"]["oracle"] == "oob"
        assert finding["evidence"]["callback_source"] == "203.0.113.9"


class TestXXEEngine:
    @pytest.mark.asyncio
    async def test_classic_file_disclosure(self):
        def app(url, params):
            return Resp(200, "<html><form action='/soap' method='post'></form></html>")

        class Client(_Client):
            async def post(self, url, data=None, headers=None, **kwargs):
                if url.endswith("/soap") and "ENTITY xxe" in (data or "") and "passwd" in (data or ""):
                    return Resp(200, "<result><data>root:x:0:0:root:/root:/bin/bash</data></result>")
                return Resp(200, "<result><ok>1</ok></result>")

        result = await XXEScanner(config(), Client(app)).scan("https://x.test/")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["type"] == "xxe"


class TestSSTIEngine:
    @pytest.mark.asyncio
    async def test_fingerprint_then_rce(self):
        import re

        def app(url, params):
            value = params.get("name", "")
            out = value
            match = re.search(r"\{\{\s*(\d+)\*(\d+)\s*\}\}", value)
            if match:
                out = str(int(match.group(1)) * int(match.group(2)))
            if "popen('id')" in value:
                out = "uid=1000(app) gid=1000(app)"
            return Resp(200, f"<form action='/hi'><input name='name'></form><p>{out}</p>")

        result = await SSTIScanner(config(), _Client(app)).scan("https://x.test/hi?name=world")
        assert result["status"] == "Vulnerable"
        types = {v["type"] for v in result["vulnerabilities"]}
        assert "ssti" in types
        assert "ssti_rce" in types

    @pytest.mark.asyncio
    async def test_echoed_braces_are_clean(self):
        def app(url, params):
            return Resp(200, f"<p>{params.get('name', '')}</p>")

        result = await SSTIScanner(config(), _Client(app)).scan("https://x.test/hi?name=world")
        assert result["status"] == "Clean"


class TestNoSQLEngine:
    @pytest.mark.asyncio
    async def test_operator_injection_on_json_login(self):
        page = '<script>fetch("/api/login",{method:"POST",body:JSON.stringify({username:u,password:p})});</script>'

        def app(url, params, data=None):
            if data is None:
                return Resp(200, page)
            body = json.loads(data)
            for value in body.values():
                if isinstance(value, dict) and "$ne" in value:
                    return Resp(200, '{"token":"abc"}')
            return Resp(401, '{"error":"invalid"}')

        result = await NoSQLInjectionScanner(config(), _Client(app)).scan("https://a.test/")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["type"] == "nosql_injection"

    @pytest.mark.asyncio
    async def test_plain_json_api_is_clean(self):
        page = '<script>fetch("/api/login",{method:"POST",body:JSON.stringify({username:u,password:p})});</script>'

        def app(url, params, data=None):
            return Resp(200, page) if data is None else Resp(401, '{"error":"invalid"}')

        result = await NoSQLInjectionScanner(config(), _Client(app)).scan("https://a.test/")
        assert result["status"] == "Clean"


class TestCRLFEngine:
    @pytest.mark.asyncio
    async def test_header_reflection_is_proven(self):
        from urllib.parse import unquote

        def app(url, params):
            nxt = params.get("next", "")
            if nxt and "sentinel" in unquote(nxt).lower():
                return Resp(302, "", {"location": unquote(nxt)})
            return Resp(200, "<form action='/go'><input name='next'></form>")

        result = await CRLFScanner(config(), _Client(app)).scan("https://x.test/go?next=/home")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["type"] == "crlf_injection"

    @pytest.mark.asyncio
    async def test_body_only_reflection_is_tentative(self):
        def app(url, params):
            return Resp(200, f"<p>{params.get('next', '')}</p>")

        result = await CRLFScanner(config(), _Client(app)).scan("https://x.test/go?next=/home")
        assert result["status"] == "Clean"
        assert all(v["confidence"] == "tentative" for v in result["vulnerabilities"])


class TestMassAssignmentEngine:
    @pytest.mark.asyncio
    async def test_extra_field_echo_is_proven(self):
        page = '<script>fetch("/api/users",{method:"POST",body:JSON.stringify({name:n,email:e})});</script>'

        def app(url, params, data=None):
            if data is None:
                return Resp(200, page)
            return Resp(201, json.dumps({"id": 1, **json.loads(data)}))

        result = await MassAssignmentScanner(config(), _Client(app)).scan("https://a.test/")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["evidence"]["field"] == "isAdmin"

    @pytest.mark.asyncio
    async def test_route_dedupes_to_one_finding(self):
        page = '<script>fetch("/api/users",{method:"POST",body:JSON.stringify({name:n,email:e})});</script>'

        def app(url, params, data=None):
            if data is None:
                return Resp(200, page)
            return Resp(201, json.dumps({"id": 1, **json.loads(data)}))

        result = await MassAssignmentScanner(config(), _Client(app)).scan("https://a.test/")
        routes = {v["evidence"]["url"] for v in result["vulnerabilities"]}
        assert len(routes) == len(result["vulnerabilities"])


class _Client:
    """Minimal async client with the two verbs the engines use."""

    def __init__(self, app):
        self.app = app

    async def get(self, url, params=None, headers=None, **kwargs):
        return self.app(url, params or {})

    async def post(self, url, data=None, headers=None, **kwargs):
        try:
            return self.app(url, {}, data=data)
        except TypeError:
            return self.app(url, {}, data)

    async def put(self, url, data=None, headers=None, **kwargs):
        try:
            return self.app(url, {}, data=data)
        except TypeError:
            return self.app(url, {}, data)
