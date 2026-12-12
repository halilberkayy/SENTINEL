"""Bug-bounty engines: takeover, IDOR, blind XSS, cache poisoning, OAuth, email."""

from __future__ import annotations

import json

import pytest

from sentinel_dast.core.config import Config
from sentinel_dast.modules.blind_xss_scanner import BlindXSSScanner
from sentinel_dast.modules.cache_poisoning_scanner import CachePoisoningScanner
from sentinel_dast.modules.crlf_scanner import CRLFScanner
from sentinel_dast.modules.email_security_scanner import EmailSecurityScanner
from sentinel_dast.modules.idor_scanner import IDORScanner
from sentinel_dast.modules.oauth_scanner import OAuthScanner
from sentinel_dast.modules.subdomain_takeover_scanner import SubdomainTakeoverScanner


class Resp:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    async def text(self):
        return self._body


def config() -> Config:
    return Config()


class Client:
    def __init__(self, get=None, post=None):
        self._get = get or (lambda url, params=None, headers=None, **kw: Resp(200, "<html></html>"))
        self._post = post or (lambda url, data=None, **kw: Resp(200, "ok"))

    async def get(self, url, params=None, headers=None, **kwargs):
        return self._get(url, params=params, headers=headers)

    async def post(self, url, data=None, headers=None, **kwargs):
        return self._post(url, data=data, headers=headers)


# ── Subdomain takeover ───────────────────────────────────────────────


class TestSubdomainTakeover:
    @pytest.mark.asyncio
    async def test_unclaimed_github_pages_is_found(self, monkeypatch):
        import sentinel_dast.modules.subdomain_takeover_scanner as module

        def fake_resolve(host):
            if host == "blog.example.com":
                return {"host": host, "cname": "acme.github.io", "a": "185.199.108.153"}
            if host == "api.example.com":
                return {"host": host, "a": "10.0.0.5"}
            return None

        monkeypatch.setattr(module, "_resolve_record", fake_resolve)

        def get(url, params=None, headers=None):
            if "blog.example.com" in url:
                return Resp(404, "<html>There isn't a GitHub Pages site here.</html>")
            if "api.example.com" in url:
                return Resp(200, "<html>API active</html>")
            return Resp(200, '<html><a href="https://blog.example.com">blog</a></html>')

        result = await SubdomainTakeoverScanner(config(), Client(get=get)).scan("https://www.example.com/")
        assert result["status"] == "Vulnerable"
        finding = result["vulnerabilities"][0]
        assert finding["type"] == "subdomain_takeover"
        assert finding["evidence"]["service"] == "GitHub Pages"
        assert finding["confidence"] == "firm"

    @pytest.mark.asyncio
    async def test_live_subdomain_is_clean(self, monkeypatch):
        import sentinel_dast.modules.subdomain_takeover_scanner as module

        monkeypatch.setattr(module, "_resolve_record", lambda host: {"host": host, "a": "10.0.0.5"})

        def get(url, params=None, headers=None):
            if "www.example.com" in url:
                return Resp(200, "<html>home</html>")
            return Resp(404, "<html>not found</html>")

        result = await SubdomainTakeoverScanner(config(), Client(get=get)).scan("https://www.example.com/")
        assert result["status"] == "Clean"

    @pytest.mark.asyncio
    async def test_generic_404_is_not_a_takeover(self, monkeypatch):
        """A 404 must not match without a service-specific marker."""
        import sentinel_dast.modules.subdomain_takeover_scanner as module

        monkeypatch.setattr(
            module, "_resolve_record", lambda host: {"host": host, "cname": "acme.github.io", "a": "1.2.3.4"}
        )
        result = await SubdomainTakeoverScanner(
            config(), Client(get=lambda url, **kw: Resp(404, "<html>Not Found</html>"))
        ).scan("https://www.example.com/")
        assert not [v for v in result["vulnerabilities"] if v["type"] == "subdomain_takeover"]


# ── IDOR ─────────────────────────────────────────────────────────────


class TestIDOR:
    @pytest.mark.asyncio
    async def test_object_swap_is_detected(self):
        users = {1: "alice", 2: "bob", 3: "carol", 16: "dave", 1000: "zed"}

        def get(url, params=None, headers=None):
            uid = int((params or {}).get("id", 0))
            if uid not in users:
                return Resp(404, "<html>missing</html>")
            return Resp(200, f"<html><h1>Account</h1><p>{users[uid]}</p><p>{'x' * uid}</p></html>")

        result = await IDORScanner(config(), Client(get=get)).scan("https://app.test/user?id=1")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["type"] == "idor"

    @pytest.mark.asyncio
    async def test_small_json_objects_still_count(self):
        """A short JSON object differs from its neighbour by a byte or two, not 20."""

        def get(url, params=None, headers=None):
            if not params or "id" not in params:
                return Resp(200, "<html>object view</html>")
            uid = int(params["id"])
            if uid > 5:
                return Resp(404, "{}")
            return Resp(200, json.dumps({"id": uid}))

        result = await IDORScanner(config(), Client(get=get)).scan("https://api.test/v1/user?id=1")
        assert result["status"] == "Vulnerable"

    @pytest.mark.asyncio
    async def test_listing_page_is_not_idor(self):
        def get(url, params=None, headers=None):
            return Resp(200, "<html><table><tr>alpha</tr><tr>beta</tr></table></html>")

        result = await IDORScanner(config(), Client(get=get)).scan("https://app.test/user?id=1")
        assert result["status"] == "Clean"

    @pytest.mark.asyncio
    async def test_unstable_page_is_not_idor(self):
        import itertools

        counter = itertools.count()

        def get(url, params=None, headers=None):
            return Resp(200, f"<html>tick {next(counter)}</html>")

        result = await IDORScanner(config(), Client(get=get)).scan("https://app.test/user?id=1")
        assert result["status"] == "Clean"


# ── Blind XSS ────────────────────────────────────────────────────────


class TestBlindXSS:
    @pytest.mark.asyncio
    async def test_callback_proves_blind_xss(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_OOB_BASE_URL", "https://cb.test")
        import sentinel_dast.modules.blind_xss_scanner as module
        from sentinel_dast.core.oob import session_for as real_session_for

        holder = {}

        def factory(*args, **kwargs):
            holder["session"] = real_session_for(*args, **kwargs)
            return holder["session"]

        monkeypatch.setattr(module, "session_for", factory)
        page = "<form action='/comment' method='post'><input name='comment'></form>"

        def post(url, data=None, headers=None):
            value = (data or {}).get("comment", "")
            if "/oob/" in value and holder.get("session"):
                token = value.split("/oob/")[1].split('"')[0].strip("/<> ")
                holder["session"].record(token, source_ip="198.51.100.7")
            return Resp(200, "<p>thanks</p>")

        result = await BlindXSSScanner(config(), Client(post=post, get=lambda url, **kw: Resp(200, page))).scan(
            "https://app.test/"
        )
        assert result["status"] == "Vulnerable"
        finding = result["vulnerabilities"][0]
        assert finding["type"] == "blind_xss"
        assert finding["evidence"]["callback_source"] == "198.51.100.7"

    @pytest.mark.asyncio
    async def test_without_oob_it_skips_instead_of_guessing(self, monkeypatch):
        monkeypatch.delenv("SENTINEL_OOB_BASE_URL", raising=False)
        result = await BlindXSSScanner(config(), Client()).scan("https://app.test/")
        assert result["status"] == "Skipped"
        assert "SENTINEL_OOB_BASE_URL" in result["details"]


# ── Cache poisoning ──────────────────────────────────────────────────


class TestCachePoisoning:
    @pytest.mark.asyncio
    async def test_poison_surviving_a_headerless_request_is_found(self):
        cache: dict[str, Resp] = {}

        def get(url, params=None, headers=None):
            headers = headers or {}
            if url in cache and "X-Forwarded-Host" not in headers:
                return cache[url]
            host = headers.get("X-Forwarded-Host", "app.test")
            body = f'<html><link href="https://{host}/s.css"><a href="https://{host}/x">home</a></html>'
            response = Resp(200, body, {"x-cache": "HIT"})
            cache[url] = response
            return response

        result = await CachePoisoningScanner(config(), Client(get=get)).scan("https://app.test/home")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["evidence"]["header"] == "X-Forwarded-Host"

    @pytest.mark.asyncio
    async def test_cache_that_keys_on_header_is_clean(self):
        def get(url, params=None, headers=None):
            return Resp(200, "<html>static</html>", {"x-cache": "MISS"})

        result = await CachePoisoningScanner(config(), Client(get=get)).scan("https://app.test/home")
        assert result["status"] == "Clean"


# ── OAuth ────────────────────────────────────────────────────────────


class TestOAuth:
    @pytest.mark.asyncio
    async def test_permissive_server_is_reported(self):
        from urllib.parse import parse_qs, urlparse

        def get(url, params=None, headers=None):
            if "/.well-known" in url:
                return Resp(404)
            if "authorize" in url:
                query = parse_qs(urlparse(url).query)
                redirect = (query.get("redirect_uri") or [""])[0]
                if (query.get("response_type") or ["code"])[0] == "token":
                    return Resp(302, "", {"location": f"{redirect}#access_token=abc"})
                state = (query.get("state") or [""])[0]
                return Resp(302, "", {"location": f"{redirect}?code=xyz" + (f"&state={state}" if state else "")})
            return Resp(
                200, '<a href="/oauth/authorize?client_id=abc&redirect_uri=https://app.test/cb&state=s1">Login</a>'
            )

        result = await OAuthScanner(config(), Client(get=get)).scan("https://app.test/")
        types = {v["type"] for v in result["vulnerabilities"]}
        assert "oauth_redirect_uri" in types
        assert "oauth_implicit_flow" in types

    @pytest.mark.asyncio
    async def test_strict_server_is_clean(self):
        from urllib.parse import parse_qs, urlparse

        def get(url, params=None, headers=None):
            if "authorize" in url:
                query = parse_qs(urlparse(url).query)
                redirect = (query.get("redirect_uri") or [""])[0]
                if urlparse(redirect).hostname != "app.test":
                    return Resp(400, "invalid redirect_uri")
                if "state" not in query:
                    return Resp(400, "state required")
                return Resp(302, "", {"location": f"{redirect}?code=x&state={query['state'][0]}"})
            return Resp(200, '<a href="/authorize?client_id=abc&redirect_uri=https://app.test/cb&state=s1">Login</a>')

        result = await OAuthScanner(config(), Client(get=get)).scan("https://app.test/")
        assert result["status"] == "Clean"


# ── Email posture ────────────────────────────────────────────────────


class TestEmailSecurity:
    def _patch_dns(self, monkeypatch, spf, dmarc, mx, dkim):
        import sentinel_dast.modules.email_security_scanner as module

        monkeypatch.setattr(module, "_txt_records", lambda name: spf if name == "weak.test" else dmarc)
        monkeypatch.setattr(module, "_mx_records", lambda domain: mx)
        monkeypatch.setattr(module, "_dkim_selectors", lambda domain: dkim)

    @pytest.mark.asyncio
    async def test_weak_posture_reports_each_gap(self, monkeypatch):
        self._patch_dns(monkeypatch, ["v=spf1 +all"], [], ["10 mail.weak.test"], [])
        result = await EmailSecurityScanner(config(), None).scan("https://weak.test/")
        types = {v["type"] for v in result["vulnerabilities"]}
        assert "email_dmarc" in types
        assert "email_spf" in types
        assert "email_dkim" in types

    @pytest.mark.asyncio
    async def test_strong_posture_is_clean(self, monkeypatch):
        self._patch_dns(
            monkeypatch,
            ["v=spf1 -all"],
            ["v=DMARC1; p=reject; sp=reject; pct=100"],
            ["10 mail.weak.test"],
            ["selector1"],
        )
        result = await EmailSecurityScanner(config(), None).scan("https://weak.test/")
        assert result["status"] == "Clean"

    @pytest.mark.asyncio
    async def test_multiple_spf_records_are_a_finding(self, monkeypatch):
        self._patch_dns(
            monkeypatch,
            ["v=spf1 -all", "v=spf1 include:x.test -all"],
            ["v=DMARC1; p=reject"],
            ["10 mx"],
            ["s1"],
        )
        result = await EmailSecurityScanner(config(), None).scan("https://weak.test/")
        titles = [v["title"] for v in result["vulnerabilities"]]
        assert any("Multiple SPF" in title for title in titles)

    @pytest.mark.asyncio
    async def test_dmarc_p_none_is_reported(self, monkeypatch):
        self._patch_dns(monkeypatch, ["v=spf1 -all"], ["v=DMARC1; p=none"], ["10 mx"], ["s1"])
        result = await EmailSecurityScanner(config(), None).scan("https://weak.test/")
        assert any("p=none" in v["title"] for v in result["vulnerabilities"])


class TestCRLFBodyReflectionIsNotAFinding:
    """A marker echoed in the body is the payload itself, not CRLF injection."""

    @pytest.mark.asyncio
    async def test_body_echo_alone_is_clean(self):
        def get(url, params=None, headers=None):
            nxt = (params or {}).get("next", "")
            return Resp(200, f"<form action='/go'><input name='next'></form><p>{nxt}</p>")

        result = await CRLFScanner(config(), Client(get=get)).scan("https://x.test/go?next=/home")
        assert result["status"] == "Clean"
        assert result["vulnerabilities"] == []

    @pytest.mark.asyncio
    async def test_header_placement_is_proven(self):
        def get(url, params=None, headers=None):
            nxt = (params or {}).get("next", "")
            if "sentinel" in nxt.lower():
                return Resp(302, "", {"location": nxt})
            return Resp(200, "<form action='/go'><input name='next'></form>")

        result = await CRLFScanner(config(), Client(get=get)).scan("https://x.test/go?next=/home")
        assert result["status"] == "Vulnerable"
        assert result["vulnerabilities"][0]["evidence"]["in_header"] is True


class TestThrottleHandling:
    """A 429 must come back as a response, and Retry-After must be honoured."""

    def test_retry_after_is_parsed_and_capped(self):
        from sentinel_dast.core.http_client import _retry_after

        assert _retry_after({"Retry-After": "7"}) == 7.0
        assert _retry_after({"retry-after": "9999"}) == 30.0
        assert _retry_after({"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}) is None
        assert _retry_after({}) is None

    def test_throttled_reason(self):
        from sentinel_dast.core.http_client import throttled_reason

        def resp(status, headers):
            return type("R", (), {"status": status, "headers": headers})()

        assert throttled_reason(resp(429, {})) == "rate limited (HTTP 429)"
        assert throttled_reason(resp(503, {"Retry-After": "5"})) is not None
        assert throttled_reason(resp(200, {})) is None


class TestEmailUsesRegistrableDomain:
    def test_www_uses_the_apex_records(self):
        from sentinel_dast.modules.email_security_scanner import _registered_domain

        assert _registered_domain("www.nubank.com.br") == "nubank.com.br"
        assert _registered_domain("api.planethoster.net") == "planethoster.net"
        assert _registered_domain("a.b.co.uk") == "b.co.uk"
        assert _registered_domain("localhost") == "localhost"

    @pytest.mark.asyncio
    async def test_www_host_reads_apex_spf(self, monkeypatch):
        import sentinel_dast.modules.email_security_scanner as module

        seen = []

        def fake_txt(name):
            seen.append(name)
            return ["v=spf1 -all"] if name == "nubank.com.br" else ["v=DMARC1; p=reject"]

        monkeypatch.setattr(module, "_txt_records", fake_txt)
        monkeypatch.setattr(module, "_mx_records", lambda domain: ["10 mx"])
        monkeypatch.setattr(module, "_dkim_selectors", lambda domain: ["s1"])

        result = await EmailSecurityScanner(config(), None).scan("https://www.nubank.com.br/")
        assert "nubank.com.br" in seen
        assert result["status"] == "Clean"
