"""Injection surface tests: what a scanner can actually reach, and how it encodes."""

import pytest

from sentinel_dast.core.injection import (
    InjectionPoint,
    classify_hint,
    discover_json_endpoints,
    discover_surface,
    points_from_cookies,
    points_from_forms,
    points_from_headers,
    points_from_json,
    points_from_openapi,
    points_from_path,
    points_from_url,
    prioritise,
)


class FakeResponse:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    async def text(self):
        return self._body


class FakeClient:
    def __init__(self, pages=None):
        self.pages = pages or {}
        # A one-entry page map means "this is the landing page"; an empty map
        # serves an empty document.
        self.default = None if pages else "<html></html>"

    async def get(self, url, **kwargs):
        if url in self.pages:
            return FakeResponse(200, self.pages[url])
        return FakeResponse(200, self.default or "")


class TestPointDiscovery:
    def test_query_points_keep_other_parameters(self):
        points = points_from_url("https://shop.test/search?q=hat&id=7")
        assert {p.name for p in points} == {"q", "id"}
        spec = points[0].with_payload("PAY")
        assert spec.params == {"q": "PAY", "id": "7"}
        assert spec.url == "https://shop.test/search"

    def test_form_points_include_method_and_action(self):
        html = '<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>'
        points = points_from_forms(html, "https://app.test/")
        assert {p.name for p in points} == {"user", "pass"}
        spec = points[0].with_payload("PAY")
        assert spec.method == "POST"
        assert spec.url == "https://app.test/login"
        assert spec.data["user"] == "PAY"

    def test_multipart_detected_from_enctype(self):
        html = '<form action="/up" method="post" enctype="multipart/form-data">' '<input name="title"></form>'
        assert points_from_forms(html, "https://app.test/")[0].location == "multipart"

    def test_nested_json_key_is_set_not_replaced(self):
        point = points_from_json({"user": {"name": "a"}, "role": "user"}, "https://api.test/u", "PUT")[0]
        spec = point.with_payload("PAY")
        assert spec.json_body["user"]["name"] == "PAY"
        assert spec.json_body["role"] == "user"

    def test_path_segment_point_is_url_encoded(self):
        point = points_from_path("https://x.test/users/42/edit")[0]
        assert point.location == "path"
        assert "42" in point.with_payload("1 OR 1=1").url
        assert " " not in point.with_payload("1 OR 1=1").url

    def test_cookie_and_header_points(self):
        assert points_from_cookies({"session": "abc"}, "https://x.test/")[0].location == "cookie"
        names = {p.name for p in points_from_headers({}, "https://x.test/")}
        assert {"Host", "X-Forwarded-For", "Referer"} <= names

    def test_request_spec_curl_roundtrip(self):
        point = points_from_url("https://shop.test/s?q=1")[0]
        curl = point.with_payload("a b").as_curl()
        assert "q=a+b" in curl or "q=a%20b" in curl
        assert curl.startswith("curl")


class TestHints:
    @pytest.mark.parametrize(
        ("name", "hint"),
        [
            ("id", "sql"),
            ("user_id", "sql"),
            ("q", "html"),
            ("searchQuery", "html"),
            ("redirect_url", "url"),
            ("file", "file"),
            ("cmd", "command"),
            ("xml", "xml"),
        ],
    )
    def test_hint_classification(self, name, hint):
        assert classify_hint(name) == hint

    def test_generic_names_are_unknown(self):
        assert classify_hint("user") == "unknown"
        assert classify_hint("User-Agent") == "unknown"

    def test_prioritise_puts_matching_hints_first(self):
        points = points_from_url("https://x.test/s?q=1&id=2")
        ordered = prioritise(points, wanted_hints=("sql",))
        assert ordered[0].name == "id"


class TestJsonEndpointDiscovery:
    def test_fetch_with_method_and_stringify(self):
        html = """<script>
        fetch('/api/login', {method: 'POST', body: JSON.stringify({username: u, password: p})});
        </script>"""
        endpoints = discover_json_endpoints(html, "https://app.test/")
        assert endpoints[0][0] == "https://app.test/api/login"
        assert endpoints[0][1] == "POST"
        assert set(endpoints[0][2]) == {"username", "password"}

    def test_nested_object_body_is_read_whole(self):
        html = "<script>fetch('/api/u',{method:'PUT',body:JSON.stringify({name:n,profile:{bio:b,age:1}})});</script>"
        body = discover_json_endpoints(html, "https://app.test/")[0][2]
        assert "profile" in body

    def test_get_without_body_is_ignored(self):
        assert discover_json_endpoints("<script>fetch('/api/x');</script>", "https://a.test/") == []


class TestOpenApi:
    def test_paths_and_json_bodies_become_points(self):
        document = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.test/v1"}],
            "paths": {
                "/users": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
                                    }
                                }
                            }
                        }
                    }
                },
                "/items": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}},
            },
        }
        points, routes = points_from_openapi(document, "https://api.test")
        assert "https://api.test/v1/users" in routes
        assert {p.name for p in points} == {"name", "age", "q"}
        json_point = next(p for p in points if p.name == "name")
        assert json_point.location == "json"


class TestSurface:
    @pytest.mark.asyncio
    async def test_surface_includes_forms_and_json(self):
        html = (
            '<form action="/save" method="post"><input name="title"></form>'
            "<script>fetch('/api/login',{method:'POST',body:JSON.stringify({email:e})});</script>"
        )
        surface = await discover_surface(FakeClient({"https://app.test/": html}), "https://app.test/")
        locations = {p.location for p in surface.points}
        assert "json" in locations
        assert "header" in locations  # headers are always included by default

    @pytest.mark.asyncio
    async def test_error_page_yields_no_form_points(self):
        class ErrorClient:
            async def get(self, url, **kwargs):
                return FakeResponse(503, "<html>maintenance</html>")

        surface = await discover_surface(ErrorClient(), "https://app.test/")
        assert surface.for_location("form", "json") == []

    def test_dedupe_keeps_first_per_identity(self):
        from sentinel_dast.core.injection import Surface

        point = InjectionPoint(name="q", location="query", method="GET", url="https://x.test/", query={"q": "1"})
        surface = Surface(points=[point, point])
        assert len(surface.dedupe().points) == 1
