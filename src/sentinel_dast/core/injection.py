"""
Injection surface model — where a payload can go besides one query string.

Legacy modules all did this:

    test_url = f"{url}?{param}={payload}"

which silently capped every detector at the URL query string. Real targets carry
input in form bodies, JSON, headers, cookies and path segments. This module models
all of them as one ``InjectionPoint`` so a scanner can say "give me every surface,
send this vector everywhere, and build me a request for it".

Discovery sources, cheapest first:
  * URL query parameters
  * form actions (urlencoded, multipart, JSON bodies derived from field names)
  * cookies and forwarding headers the app clearly reflects
  * path segments of the current route
  * an optional crawler pass over same-host links and form actions
  * an optional OpenAPI/Swagger document, when the target publishes one
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

logger = logging.getLogger(__name__)

# Headers worth injecting: proxies/routers that build URLs or SQL from them.
INJECTABLE_HEADERS: tuple[str, ...] = (
    "Referer",
    "User-Agent",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Real-IP",
    "X-Original-URL",
    "X-Rewrite-URL",
    "Origin",
    "Host",
    "X-Api-Version",
)

# Parameters whose names hint at a specific sink, used to order (not restrict) tests.
SINK_HINTS: dict[str, tuple[str, ...]] = {
    "sql": (
        "id",
        "uid",
        "account",
        "order",
        "sort",
        "filter",
        "cat",
        "category",
        "product",
        "item",
        "page",
        "limit",
        "offset",
        "num",
        "count",
        "year",
        "month",
        "date",
    ),
    "file": (
        "file",
        "path",
        "template",
        "include",
        "doc",
        "document",
        "view",
        "load",
        "read",
        "dir",
        "folder",
        "download",
        "attachment",
    ),
    "url": (
        "url",
        "uri",
        "link",
        "href",
        "src",
        "dest",
        "destination",
        "redirect",
        "return",
        "next",
        "continue",
        "callback",
        "target",
        "image",
        "avatar",
        "feed",
        "host",
        "domain",
        "site",
    ),
    "html": (
        "q",
        "query",
        "search",
        "searchquery",
        "s",
        "keyword",
        "term",
        "name",
        "title",
        "comment",
        "message",
        "content",
        "text",
        "body",
        "desc",
        "description",
        "bio",
        "html",
        "input",
        "value",
    ),
    "template": ("name", "template", "message", "content", "title", "subject", "greeting"),
    "command": ("cmd", "exec", "command", "ping", "host", "ip", "domain", "target", "run", "shell", "query"),
    "xml": ("xml", "data", "payload", "body", "soap", "document", "feed", "import"),
}

MAX_POINTS = 120


@dataclass
class RequestSpec:
    """A complete request a scanner can send for one payload."""

    method: str
    url: str
    params: dict[str, str] | None = None
    data: Any = None
    json_body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def kwargs(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.params:
            out["params"] = self.params
        if self.data is not None:
            out["data"] = self.data
        if self.json_body is not None:
            out["json"] = self.json_body
        if self.headers:
            out["headers"] = self.headers
        if self.cookies:
            out["cookies"] = self.cookies
        return out

    def as_curl(self) -> str:
        parts = ["curl", "-sS", "-X", self.method.upper()]
        full = self.url
        if self.params:
            full = f"{full}{'&' if '?' in full else '?'}{urlencode(self.params)}"
        parts.append(f"'{full}'")
        for key, value in self.headers.items():
            parts.append(f"-H '{key}: {value}'")
        if self.cookies:
            parts.append(f"-b '{'; '.join(f'{k}={v}' for k, v in self.cookies.items())}'")
        if self.json_body is not None:
            parts.append("-H 'Content-Type: application/json'")
            parts.append(f"--data-raw '{json.dumps(self.json_body)}'")
        elif self.data is not None:
            if isinstance(self.data, dict):
                parts.append(f"--data '{urlencode(self.data)}'")
            else:
                parts.append(f"--data-raw {self.data!r}")
        return " ".join(parts)


@dataclass
class InjectionPoint:
    """One user-controllable input, plus how to build a request for it."""

    name: str
    location: str  # query | form | multipart | json | header | cookie | path
    method: str
    url: str
    original_value: str = ""
    hint: str = "unknown"  # sql | url | file | html | template | command | xml | unknown
    # Carriers used to rebuild the request with the payload in place.
    query: dict[str, str] = field(default_factory=dict)
    form: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    path_segments: list[str] = field(default_factory=list)
    path_index: int = -1
    content_type: str = ""
    # Dotted path inside a JSON body when ``name`` is only the leaf.
    json_key_path: str = ""

    # ── Request construction ─────────────────────────────────────────
    def with_payload(self, payload: str, *, method: str | None = None) -> RequestSpec:
        """Return the request that sends ``payload`` through this input only."""
        http_method = (method or self.method or "GET").upper()

        if self.location == "query":
            params = dict(self.query)
            params[self.name] = payload
            return RequestSpec(http_method, self.url, params=params, headers=dict(self.headers))

        if self.location == "form":
            body = dict(self.form)
            body[self.name] = payload
            if http_method in ("GET", "HEAD"):
                # A browser submits a GET form as the query string; a body on a GET
                # never reaches $_GET / request.args, so the payload would be lost.
                return RequestSpec(http_method, self.url, params=body, headers=dict(self.headers))
            headers = dict(self.headers)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            return RequestSpec(http_method, self.url, data=body, headers=headers)

        if self.location == "multipart":
            data = dict(self.form)
            data[self.name] = payload
            return RequestSpec(http_method, self.url, data=data, headers=dict(self.headers))

        if self.location == "json":
            body = _deep_set(self.json_body or {}, self.json_key_path or self.name, payload)
            return RequestSpec(http_method, self.url, json_body=body, headers=dict(self.headers))

        if self.location == "header":
            headers = dict(self.headers)
            headers[self.name] = payload
            return RequestSpec(http_method, self.url, headers=headers)

        if self.location == "cookie":
            cookies = dict(self.cookies)
            cookies[self.name] = payload
            params = dict(self.query) or None
            return RequestSpec(http_method, self.url, params=params, cookies=cookies, headers=dict(self.headers))

        if self.location == "path":
            segments = list(self.path_segments)
            if 0 <= self.path_index < len(segments):
                segments[self.path_index] = quote(payload, safe="")
            parsed = urlparse(self.url)
            new_url = urlunparse(parsed._replace(path="/" + "/".join(segments)))
            return RequestSpec(http_method, new_url, headers=dict(self.headers))

        params = dict(self.query)
        params[self.name] = payload
        return RequestSpec(http_method, self.url, params=params, headers=dict(self.headers))

    def identity_key(self) -> str:
        return f"{self.location}:{self.name}:{self.method.upper()}:{self.url}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location,
            "method": self.method,
            "url": self.url,
            "hint": self.hint,
            "original_value": self.original_value[:120],
        }

    def label(self) -> str:
        """Human label for a finding, e.g. ``JSON body field 'email' (POST /api/users)``."""
        parsed = urlparse(self.url)
        route = parsed.path or "/"
        if self.location == "query":
            return f"query parameter '{self.name}'"
        if self.location == "form":
            return f"form field '{self.name}' ({self.method.upper()} {route})"
        if self.location == "multipart":
            return f"multipart field '{self.name}' ({self.method.upper()} {route})"
        if self.location == "json":
            return f"JSON body field '{self.name}' ({self.method.upper()} {route})"
        if self.location == "header":
            return f"HTTP header '{self.name}'"
        if self.location == "cookie":
            return f"cookie '{self.name}'"
        if self.location == "path":
            return f"path segment #{self.path_index + 1} ({route})"
        return f"{self.location} '{self.name}'"


def _deep_set(body: dict[str, Any], dotted_key: str, value: Any) -> dict[str, Any]:
    """Set ``a.b.c`` inside a nested dict, creating levels as needed.

    Returns the whole body, not the innermost cursor: returning the cursor turned
    ``{"user": {"name": ...}}`` into ``{"name": ...}`` on every request.
    """
    root: dict[str, Any] = body if isinstance(body, dict) else {}
    cursor = root
    parts = dotted_key.split(".")
    for part in parts[:-1]:
        nxt = cursor.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cursor[part] = nxt
        cursor = nxt
    cursor[parts[-1]] = value
    return root


def _deep_keys(body: Any, prefix: str = "", depth: int = 0) -> list[str]:
    """Every leaf key in a JSON body as a dotted path."""
    if depth > 3:
        return []
    keys: list[str] = []
    if isinstance(body, dict):
        for key, value in body.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict | list):
                keys.extend(_deep_keys(value, path, depth + 1))
            else:
                keys.append(path)
    elif isinstance(body, list) and body:
        keys.extend(_deep_keys(body[0], f"{prefix}[0]", depth + 1))
    return keys


_HINT_SUFFIXES = (
    "_id",
    "_url",
    "_uri",
    "_path",
    "_file",
    "_name",
    "_key",
    "_token",
    "_type",
    "_from",
    "_to",
    "_at",
    "_by",
    "_count",
    "_num",
    "_page",
    "_size",
)


def classify_hint(name: str, location: str = "") -> str:
    """
    Guess the sink a parameter feeds, from its name.

    Whole-token matching only: ``user_id`` is a SQL sink, but ``user`` alone is
    not, and ``User-Agent`` is not a SQL sink just because it contains ``user``.
    """
    lowered = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if not lowered:
        return "unknown"
    tokens = [token for token in lowered.split("_") if token]
    for suffix in _HINT_SUFFIXES:
        if lowered.endswith(suffix):
            lowered_base = lowered[: -len(suffix)]
            break
    else:
        lowered_base = lowered

    for hint, names in SINK_HINTS.items():
        for candidate in names:
            if lowered == candidate or lowered_base == candidate:
                return hint
            if candidate in tokens:
                return hint
    return "unknown"


# ── Discovery ────────────────────────────────────────────────────────


def _parse_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    """Extract form definitions without a DOM dependency."""
    forms: list[dict[str, Any]] = []
    for match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
        attrs, inner = match.group(1), match.group(2)
        action_match = re.search(r"""action\s*=\s*["']([^"']*)["']""", attrs, re.I)
        method_match = re.search(r"""method\s*=\s*["']([^"']*)["']""", attrs, re.I)
        enctype_match = re.search(r"""enctype\s*=\s*["']([^"']*)["']""", attrs, re.I)

        action = urljoin(base_url, action_match.group(1) if action_match else "")
        method = (method_match.group(1) if method_match else "get").upper()
        enctype = (enctype_match.group(1) if enctype_match else "").lower()

        inputs: dict[str, str] = {}
        submit: dict[str, str] = {}
        for tag in re.finditer(r"<(input|textarea|select|button)\b([^>]*)>", inner, re.I):
            tag_attrs = tag.group(2)
            name_match = re.search(r"""name\s*=\s*["']([^"']+)["']""", tag_attrs, re.I)
            if not name_match:
                continue
            type_match = re.search(r"""type\s*=\s*["']([^"']*)["']""", tag_attrs, re.I)
            default_type = "submit" if tag.group(1).lower() == "button" else "text"
            input_type = (type_match.group(1) if type_match else default_type).lower()
            if input_type == "submit" and not submit:
                # A browser sends the name=value of the button that submitted the
                # form, and server code often checks for it (PHP's
                # isset($_POST['Submit'])). Sent with the form, never injected.
                value_match = re.search(r"""value\s*=\s*["']([^"']*)["']""", tag_attrs, re.I)
                submit[name_match.group(1)] = value_match.group(1) if value_match else ""
                continue
            if input_type in {"submit", "button", "reset", "file", "image"}:
                continue
            value_match = re.search(r"""value\s*=\s*["']([^"']*)["']""", tag_attrs, re.I)
            inputs[name_match.group(1)] = value_match.group(1) if value_match else "1"

        if inputs:
            forms.append(
                {
                    "action": action,
                    "method": method,
                    "enctype": enctype,
                    "inputs": inputs,
                    "submit": submit,
                    "has_file": "file" in inner.lower(),
                }
            )
    return forms


_JS_ROUTE_RE = re.compile(r"""["'](/[A-Za-z0-9_\-/]{1,80})["']""")
_API_VERB_RE = re.compile(r"""\b(fetch|axios\.(?:get|post|put|delete)|xhr\.open)\s*\(\s*["']([^"']+)["']""")


_JS_FETCH_CALL_RE = re.compile(r"""\bfetch\s*\(\s*["']([^"']+)["']\s*,\s*\{""", re.I)
_JS_AXIOS_CALL_RE = re.compile(r"""axios\.(post|put|patch)\s*\(\s*["']([^"']+)["']\s*,\s*(?=\{)""", re.I)
_JS_STRINGIFY_RE = re.compile(r"""JSON\.stringify\s*\(\s*\{(.*?)\}\s*\)""", re.S)
_JS_METHOD_RE = re.compile(r"""method\s*:\s*["'](post|put|patch)["']""", re.I)
_JS_OBJ_KEY_RE = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_$][\w$]*)["']?\s*:""")
_MAX_OBJECT_SPAN = 600


def _object_literal_after(text: str, start: int) -> str:
    """
    Read a balanced ``{...}`` object starting at ``start``.

    Regex alone stops at the first ``}``, which truncates any body with a nested
    object or array. Braces are counted instead, and string literals are skipped
    so a ``}`` inside a quoted value does not end the object.
    """
    if start >= len(text) or text[start] != "{":
        return ""
    depth = 0
    in_string = ""
    index = start
    limit = min(len(text), start + _MAX_OBJECT_SPAN)
    while index < limit:
        char = text[index]
        if in_string:
            if char == "\\":
                index += 2
                continue
            if char == in_string:
                in_string = ""
        elif char in ("'", '"', "`"):
            in_string = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
        index += 1
    return ""


def discover_json_endpoints(html: str, base_url: str) -> list[tuple[str, str, dict[str, Any]]]:
    """
    Find ``fetch(...)``/``axios.post(...)`` calls that post a JSON object literal.

    SPA login forms are almost never ``<form>`` elements, so without this the
    JSON surface of a React/Vue app is invisible to the scanner. Only literal
    bodies are read; computed bodies are skipped rather than guessed.

    Returns ``[(url, method, body_template)]``.
    """
    text = html or ""
    endpoints: list[tuple[str, str, dict[str, Any]]] = []

    # fetch(url, {... method: 'post' ... body: JSON.stringify({...}) ...})
    for match in _JS_FETCH_CALL_RE.finditer(text):
        block = _object_literal_after(text, match.end() - 1)
        method_match = _JS_METHOD_RE.search(block)
        if not method_match:
            continue
        body_match = _JS_STRINGIFY_RE.search(block)
        if not body_match:
            continue
        keys = [
            key
            for key in _JS_OBJ_KEY_RE.findall(body_match.group(1))
            if key not in {"headers", "mode", "credentials", "body", "method"}
        ]
        if keys:
            endpoints.append(
                (urljoin(base_url, match.group(1)), method_match.group(1).upper(), dict.fromkeys(keys, "1"))
            )

    # axios.post(url, {...})
    for match in _JS_AXIOS_CALL_RE.finditer(text):
        block = _object_literal_after(text, match.end())
        keys = [key for key in _JS_OBJ_KEY_RE.findall(block[1:-1] if block else "") if key not in {"headers", "mode"}]
        if keys:
            endpoints.append((urljoin(base_url, match.group(2)), match.group(1).upper(), dict.fromkeys(keys, "1")))

    unique: dict[tuple[str, str], tuple[str, str, dict[str, Any]]] = {}
    for item in endpoints:
        unique[(item[0], item[1])] = item
    return list(unique.values())


def discover_js_routes(html: str) -> list[str]:
    """Routes a single-page app mentions inline; feeds API-surface discovery."""
    routes: list[str] = []
    for match in _API_VERB_RE.finditer(html):
        route = match.group(2)
        if route.startswith("/"):
            routes.append(route)
    for match in _JS_ROUTE_RE.finditer(html):
        route = match.group(1)
        if (
            route.count("/") >= 1
            and not route.startswith("//")
            and not route.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico"))
        ):
            routes.append(route)
    seen: set[str] = set()
    unique: list[str] = []
    for route in routes:
        if route not in seen:
            seen.add(route)
            unique.append(route)
    return unique[:40]


def points_from_url(url: str) -> list[InjectionPoint]:
    """Query parameters already present in the URL."""
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    base = urlunparse(parsed._replace(query=""))
    return [
        InjectionPoint(
            name=name,
            location="query",
            method="GET",
            url=base,
            original_value=value,
            hint=classify_hint(name),
            query=query,
        )
        for name, value in query.items()
    ]


def points_from_path(url: str) -> list[InjectionPoint]:
    """Numeric or slug-like path segments that look like identifiers."""
    parsed = urlparse(url)
    segments = [s for s in parsed.path.split("/") if s]
    points: list[InjectionPoint] = []
    for index, segment in enumerate(segments):
        if re.fullmatch(r"\d{1,12}", segment) or re.fullmatch(r"[A-Za-z0-9_-]{1,24}", segment):
            points.append(
                InjectionPoint(
                    name=f"segment{index}",
                    location="path",
                    method="GET",
                    url=url,
                    original_value=segment,
                    hint="sql" if segment.isdigit() else "unknown",
                    path_segments=segments,
                    path_index=index,
                )
            )
    return points


def points_from_forms(html: str, base_url: str) -> list[InjectionPoint]:
    """Every form field, as urlencoded or multipart input."""
    points: list[InjectionPoint] = []
    for form in _parse_forms(html, base_url):
        location = "multipart" if form["enctype"] == "multipart/form-data" or form["has_file"] else "form"
        for name, value in form["inputs"].items():
            points.append(
                InjectionPoint(
                    name=name,
                    location=location,
                    method=form["method"],
                    url=form["action"],
                    original_value=value,
                    hint=classify_hint(name),
                    form={**form["inputs"], **form["submit"]},
                    content_type=(
                        "multipart/form-data" if location == "multipart" else "application/x-www-form-urlencoded"
                    ),
                )
            )
    return points


def points_from_json(body: Any, url: str, method: str = "POST") -> list[InjectionPoint]:
    """Every leaf key of a JSON body."""
    return [
        InjectionPoint(
            # Requests address the deep key; findings should say "email", not
            # "user.email", so the label uses the leaf while the payload uses the path.
            name=key.split(".")[-1].replace("[0]", ""),
            location="json",
            method=method,
            url=url,
            original_value=str(_deep_get(body, key) or ""),
            hint=classify_hint(key.split(".")[-1]),
            json_body=body,
            json_key_path=key,
        )
        for key in _deep_keys(body)
    ]


def _deep_get(body: Any, dotted_key: str) -> Any:
    cursor = body
    for part in re.split(r"\.|\[0\]", dotted_key):
        if not part:
            continue
        if isinstance(cursor, dict):
            cursor = cursor.get(part)
        elif isinstance(cursor, list) and cursor:
            cursor = cursor[0]
        else:
            return None
    return cursor


def points_from_headers(headers: dict[str, str], url: str) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []
    for name in INJECTABLE_HEADERS:
        points.append(
            InjectionPoint(
                name=name,
                location="header",
                method="GET",
                url=url,
                original_value=headers.get(name, ""),
                hint=classify_hint(name),
            )
        )
    return points


def points_from_cookies(cookies: dict[str, str], url: str) -> list[InjectionPoint]:
    return [
        InjectionPoint(
            name=name,
            location="cookie",
            method="GET",
            url=url,
            original_value=value,
            hint=classify_hint(name),
        )
        for name, value in cookies.items()
    ]


@dataclass
class Surface:
    """Everything a scan found that accepts input, ordered by likely value."""

    points: list[InjectionPoint] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)
    sources: dict[str, int] = field(default_factory=dict)

    def for_location(self, *locations: str) -> list[InjectionPoint]:
        wanted = {loc.lower() for loc in locations}
        return [p for p in self.points if p.location in wanted]

    def with_hint(self, *hints: str) -> list[InjectionPoint]:
        wanted = {hint.lower() for hint in hints}
        return [p for p in self.points if p.hint in wanted]

    def dedupe(self) -> Surface:
        seen: set[str] = set()
        unique: list[InjectionPoint] = []
        for point in self.points:
            key = point.identity_key()
            if key in seen:
                continue
            seen.add(key)
            unique.append(point)
        self.points = unique[:MAX_POINTS]
        return self

    def to_dict(self) -> dict[str, Any]:
        by_location: dict[str, int] = {}
        for point in self.points:
            by_location[point.location] = by_location.get(point.location, 0) + 1
        return {
            "total": len(self.points),
            "by_location": by_location,
            "routes": len(self.routes),
            "sources": self.sources,
        }


async def discover_surface(
    client: Any,
    url: str,
    *,
    crawl: bool = False,
    max_pages: int | None = None,
    include_headers: bool = True,
    include_path: bool = True,
) -> Surface:
    """
    Collect injection points for ``url``.

    One page fetch is the default. ``crawl=True`` adds the shared site map
    (``crawl_site``): forms and query parameters of up to ``max_pages`` same-host
    pages, and API routes read from the site's own script bundles. The map is
    built once per client and start URL, so every module of a scan reads the
    same crawl instead of repeating it.
    """
    surface = Surface()
    if include_headers:
        surface.points.extend(points_from_headers({}, url))
        surface.sources["headers"] = len(INJECTABLE_HEADERS)

    url_points = points_from_url(url)
    surface.points.extend(url_points)
    if url_points:
        surface.sources["query"] = len(url_points)

    # Points imported from OpenAPI / HAR / Burp files (engine ``import_files``).
    seeds = [point for point in getattr(client, "seed_points", None) or [] if _client_in_scope(client, point.url)]
    if seeds:
        surface.points.extend(seeds)
        surface.sources["imported"] = len(seeds)
    seed_routes = [route for route in getattr(client, "seed_routes", None) or [] if _client_in_scope(client, route)]
    if seed_routes:
        surface.routes.extend(seed_routes)

    if include_path:
        path_points = points_from_path(url)
        surface.points.extend(path_points)
        if path_points:
            surface.sources["path"] = len(path_points)

    try:
        response = await client.get(url)
        html = await response.text() if response is not None else ""
        status = getattr(response, "status", 0)
        set_cookie = []
        if response is not None and hasattr(response.headers, "getall"):
            set_cookie = response.headers.getall("Set-Cookie", [])
    except Exception as exc:  # noqa: BLE001 - discovery is best effort
        logger.debug("Surface discovery fetch failed: %s", exc)
        return surface.dedupe()

    if status and status >= 400:
        logger.debug("Surface discovery got HTTP %s for %s", status, url)
        return surface.dedupe()

    form_points = points_from_forms(html, url)
    surface.points.extend(form_points)
    if form_points:
        surface.sources["forms"] = len(form_points)

    json_points: list[InjectionPoint] = []
    for endpoint_url, method, template in discover_json_endpoints(html, url):
        json_points.extend(points_from_json(template, endpoint_url, method))
    surface.points.extend(json_points)
    if json_points:
        surface.sources["json"] = len(json_points)

    cookies = _cookies_from_set_cookie(set_cookie)
    cookie_points = points_from_cookies(cookies, url)
    surface.points.extend(cookie_points)
    if cookie_points:
        surface.sources["cookies"] = len(cookie_points)

    js_routes = discover_js_routes(html)
    if js_routes:
        surface.routes.extend(js_routes)
        surface.sources["js_routes"] = len(js_routes)

    if crawl:
        site = await crawl_site(client, url, html, max_pages=max_pages or CRAWL_PAGES)
        crawled: list[InjectionPoint] = []
        for page, page_html in site.pages.items():
            if page == url:
                continue
            crawled.extend(points_from_forms(page_html, page))
            crawled.extend(points_from_url(page))
            for endpoint_url, method, template in discover_json_endpoints(page_html, page):
                crawled.extend(points_from_json(template, endpoint_url, method))
        for route in site.routes:
            crawled.extend(points_from_url(route))
        # Crawled inputs go ahead of the header and cookie points of the start
        # page, so the point cap trims the least likely sinks, not the new pages.
        surface.points = [*url_points, *seeds, *crawled, *surface.points]
        surface.routes.extend(site.routes)
        surface.sources["crawled_pages"] = len(site.pages)
        if site.routes:
            surface.sources["bundle_routes"] = len(site.routes)

    return surface.dedupe()


def _client_in_scope(client: Any, url: str) -> bool:
    check = getattr(client, "is_in_scope", None)
    return True if check is None else bool(check(url))


def _cookies_from_set_cookie(set_cookie: Iterable[str]) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for header in set_cookie:
        pair = str(header).split(";", 1)[0]
        if "=" in pair:
            name, value = pair.split("=", 1)
            cookies[name.strip()] = value.strip()
    return cookies


CRAWL_PAGES = 30
SCRIPT_BUNDLES = 8
_PAGE_BYTES = 500_000
_SCRIPT_BYTES = 4_000_000
_MAX_ROUTES = 200
_API_GUESSES = ("/api", "/api/v1", "/api/v2", "/api/users", "/graphql", "/rest")
# Links a crawler must not open: they end the session or change data.
_UNSAFE_LINK_RE = re.compile(
    r"(?i)log-?out|sign-?out|log-?off|/delete|/remove|/destroy|[?&](?:action|do)=(?:delete|remove)"
)
_STATIC_RE = re.compile(
    r"(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|zip|gz|mp4|webm)(?:$|\?)"
)
_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"'#]+)["']""", re.I)
_PRELOAD_RE = re.compile(r"""<link\b[^>]*\bhref\s*=\s*["']([^"'#]+\.m?js)["']""", re.I)
# API routes in bundles: "/api/Products", `${host}/rest/products/search?q=${t}`.
_BUNDLE_API_RE = re.compile(
    r"""(?:["'`]|\})(/(?:api|rest|graphql|v\d{1,2})(?:/[A-Za-z0-9_.\-]{1,60}){0,6}/?)(?:\?([A-Za-z_][A-Za-z0-9_]{0,30})=)?"""
)
# Any relative link with a query parameter: "./redirect?to=https://github.com/...".
_BUNDLE_QUERY_RE = re.compile(
    r"""["'`](\.{0,2}/[A-Za-z0-9_\-/.]{1,80})\?([A-Za-z_][A-Za-z0-9_]{0,30})=([^"'`$\s&<>]{0,200})"""
)


@dataclass
class SiteMap:
    """What one crawl of a site found: pages (url -> html) and routes read from scripts."""

    pages: dict[str, str] = field(default_factory=dict)
    routes: list[str] = field(default_factory=list)


async def crawl_site(client: Any, url: str, html: str | None = None, *, max_pages: int = CRAWL_PAGES) -> SiteMap:
    """
    The site map for ``url``, built once per client and shared by every caller.

    Modules run concurrently and each asks for the surface; without the cache a
    30-page crawl would be repeated by every module of the scan.
    """
    cache = getattr(client, "_site_maps", None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            client._site_maps = cache
        except AttributeError:  # a client that takes no attributes: crawl without sharing
            return await _build_site_map(client, url, html, max_pages)
    task = cache.get(url)
    if task is None:
        task = asyncio.ensure_future(_build_site_map(client, url, html, max_pages))
        cache[url] = task
    return await asyncio.shield(task)


async def _fetch_text(client: Any, url: str, limit: int) -> str | None:
    try:
        response = await client.get(url)
        if response is None or getattr(response, "status", 0) >= 400:
            return None
        text = await response.text()
    except Exception:  # noqa: BLE001 - crawling is best effort
        return None
    return str(text or "")[:limit]


async def _build_site_map(client: Any, base: str, html: str | None, max_pages: int) -> SiteMap:
    site = SiteMap()
    base_host = urlparse(base).hostname or ""
    if html is None:
        html = await _fetch_text(client, base, _PAGE_BYTES) or ""
    site.pages[base] = html
    scripts = _same_host_scripts(html, base, base_host)
    queue = _same_host_links(html, base, base_host)
    for route in [*discover_js_routes(html), *_API_GUESSES]:
        candidate = urljoin(base, route)
        if urlparse(candidate).hostname == base_host:
            queue.append(candidate)

    seen = {base}
    while queue and len(seen) < max_pages:
        page = queue.pop(0)
        if page in seen or not _in_scope(client, page):
            continue
        seen.add(page)
        page_html = await _fetch_text(client, page, _PAGE_BYTES)
        if page_html is None:
            continue
        site.pages[page] = page_html
        queue.extend(_same_host_links(page_html, page, base_host))
        scripts.extend(_same_host_scripts(page_html, page, base_host))

    routes: list[str] = []
    for script in list(dict.fromkeys(scripts))[:SCRIPT_BUNDLES]:
        if not _in_scope(client, script):
            continue
        source = await _fetch_text(client, script, _SCRIPT_BYTES)
        if source:
            routes.extend(bundle_routes(source, base))
    site.routes = [r for r in dict.fromkeys(routes) if _in_scope(client, r)][:_MAX_ROUTES]
    return site


def _in_scope(client: Any, url: str) -> bool:
    return _client_in_scope(client, url) and not _UNSAFE_LINK_RE.search(url)


def bundle_routes(source: str, base: str) -> list[str]:
    """
    Same-host API routes and parameterised links named in a script bundle.

    A single-page app has no links in its HTML: its API lives in the bundle as
    string or template literals. A route with ``?name=`` gets a sample value so
    it becomes a query injection point.
    """
    host = urlparse(base).hostname
    found: list[str] = []
    for path, param in _BUNDLE_API_RE.findall(source):
        found.append(urljoin(base, f"{path}?{param}=1" if param else path))
    for path, param, value in _BUNDLE_QUERY_RE.findall(source):
        found.append(urljoin(base, f"{path}?{urlencode({param: value or '1'})}"))
    return [u for u in dict.fromkeys(found) if urlparse(u).hostname == host and not _UNSAFE_LINK_RE.search(u)]


def _same_host_scripts(html: str, base: str, host: str) -> list[str]:
    scripts = []
    for match in [*_SCRIPT_SRC_RE.finditer(html), *_PRELOAD_RE.finditer(html)]:
        candidate = urljoin(base, match.group(1))
        parsed = urlparse(candidate)
        if parsed.hostname == host and parsed.scheme in ("http", "https"):
            scripts.append(candidate)
    return scripts


def _same_host_links(html: str, base: str, host: str) -> list[str]:
    """Same-host page links, query string kept (it is often the only input), fragment dropped."""
    links: list[str] = []
    for match in re.finditer(r"""href\s*=\s*["']([^"'#]+)["']""", html, re.I):
        candidate = urljoin(base, match.group(1).replace("&amp;", "&"))
        parsed = urlparse(candidate)
        if (
            parsed.hostname == host
            and parsed.scheme in ("http", "https")
            and not _STATIC_RE.search(parsed.path)
            and not _UNSAFE_LINK_RE.search(candidate)
        ):
            links.append(candidate)
    return list(dict.fromkeys(links))


async def crawl_targets(client: Any, url: str, kind: str, *, limit: int = 6) -> list[str]:
    """
    Extra URLs from the site map for modules that test one URL at a time.

    ``kind``: ``redirect`` (links with a redirect-style parameter), ``query``
    (anything with a query string, API routes first), ``api`` (API routes) or
    ``forms`` (pages that carry a form).
    """
    site = await crawl_site(client, url)
    candidates: list[str] = []
    everything = [*site.pages, *site.routes]
    if kind == "redirect":
        candidates = [u for u in everything if any(_REDIRECT_PARAM_RE.match(k) for k, _ in _query_pairs(u))]
    elif kind == "query":
        with_query = [u for u in everything if urlparse(u).query]
        candidates = sorted(with_query, key=lambda u: 0 if _API_PATH_RE.search(u) else 1)
    elif kind == "api":
        candidates = [u.split("?", 1)[0] for u in everything if _API_PATH_RE.search(u)]
    elif kind == "forms":
        candidates = [page for page, page_html in site.pages.items() if "<form" in page_html.lower()]
    # One URL per endpoint and parameter set: six "/redirect?to=..." links are one test.
    unique: dict[tuple[str, tuple[str, ...]], str] = {}
    for candidate in candidates:
        parsed = urlparse(candidate)
        shape = (parsed.path.rstrip("/") or "/", tuple(sorted(k for k, _ in _query_pairs(candidate))))
        if candidate != url and shape not in unique:
            unique[shape] = candidate
    return list(unique.values())[:limit]


_REDIRECT_PARAM_RE = re.compile(
    r"(?i)^(?:to|url|uri|next|redirect|redirect_?ur[il]|return|return_?to|returnurl|dest|destination|continue|goto|target|r|u)$"
)
_API_PATH_RE = re.compile(r"(?i)/(?:api|rest|graphql|v\d{1,2})(?:/|$|\?)")


def _query_pairs(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlparse(url).query, keep_blank_values=True)


# ── OpenAPI / Swagger ───────────────────────────────────────────────


def points_from_openapi(document: dict[str, Any], base_url: str) -> tuple[list[InjectionPoint], list[str]]:
    """
    Build injection points from an OpenAPI 3 / Swagger 2 document.

    Parameter names and example values come from the document, which is what makes
    typed APIs testable without crawling.
    """
    points: list[InjectionPoint] = []
    routes: list[str] = []
    servers = []
    for server in document.get("servers", []) or []:
        url_value = server.get("url")
        if isinstance(url_value, str) and url_value.startswith("http"):
            servers.append(url_value.rstrip("/"))
    base = servers[0] if servers else base_url.rstrip("/")
    if document.get("basePath"):
        base = base + str(document["basePath"]).rstrip("/")

    for route, methods in (document.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for method, operation in methods.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                continue
            full_url = base + route
            routes.append(full_url)
            params = list(operation.get("parameters") or [])
            body_schema = _body_schema(operation)
            query: dict[str, str] = {}
            form: dict[str, str] = {}
            for param in params:
                if not isinstance(param, dict):
                    continue
                name = str(param.get("name") or "")
                where = str(param.get("in") or "query")
                sample = _sample_value(param.get("schema") or {})
                if not name:
                    continue
                if where == "query":
                    query[name] = sample
                    points.append(
                        InjectionPoint(
                            name=name,
                            location="query",
                            method=method.upper(),
                            url=full_url,
                            original_value=sample,
                            hint=classify_hint(name),
                            query=dict(query),
                        )
                    )
                elif where == "header":
                    points.append(
                        InjectionPoint(
                            name=name,
                            location="header",
                            method=method.upper(),
                            url=full_url,
                            original_value=sample,
                            hint=classify_hint(name),
                        )
                    )
                elif where in ("formData", "body") and method.lower() != "get":
                    form[name] = sample
            if body_schema and method.lower() != "get":
                body = _example_from_schema(body_schema)
                if isinstance(body, dict) and body:
                    points.extend(points_from_json(body, full_url, method.upper()))
                elif form:
                    for name, value in form.items():
                        points.append(
                            InjectionPoint(
                                name=name,
                                location="form",
                                method=method.upper(),
                                url=full_url,
                                original_value=value,
                                hint=classify_hint(name),
                                form=dict(form),
                            )
                        )
    return points, routes


def _body_schema(operation: dict[str, Any]) -> dict[str, Any] | None:
    body = operation.get("requestBody")
    if isinstance(body, dict):
        content = body.get("content") or {}
        for media_type in ("application/json", "application/x-www-form-urlencoded"):
            if media_type in content:
                schema = content[media_type].get("schema")
                if isinstance(schema, dict):
                    return schema
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("in") == "body" and isinstance(param.get("schema"), dict):
            return param["schema"]
    return None


def _example_from_schema(schema: dict[str, Any], depth: int = 0) -> Any:
    if depth > 3:
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {
            str(key): _example_from_schema(value, depth + 1) or "1"
            for key, value in (schema.get("properties") or {}).items()
            if isinstance(value, dict)
        }
    if kind == "array":
        item = _example_from_schema(schema.get("items") or {}, depth + 1)
        return [item] if item is not None else ["1"]
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return True
    if kind == "string":
        fmt = str(schema.get("format") or "")
        return {
            "date": "2024-01-01",
            "date-time": "2024-01-01T00:00:00Z",
            "email": "a@b.test",
            "uuid": "00000000-0000-0000-0000-000000000000",
        }.get(fmt, "1")
    return "1"


def _sample_value(schema: dict[str, Any]) -> str:
    value = _example_from_schema(schema)
    return str(value) if value is not None else "1"


def points_from_openapi_urls(urls: list[str], base_url: str) -> list[InjectionPoint]:
    """Fallback: treat declared paths as query-string endpoints with a generic id."""
    points: list[InjectionPoint] = []
    for route in urls:
        full = urljoin(base_url, route)
        if "{" in route:
            points.append(
                InjectionPoint(
                    name="id",
                    location="query",
                    method="GET",
                    url=full.split("{")[0],
                    original_value="1",
                    hint="sql",
                    query={"id": "1"},
                )
            )
    return points


# ── Ordering ────────────────────────────────────────────────────────


HINT_PRIORITY: dict[str, int] = {
    "sql": 0,
    "file": 1,
    "url": 2,
    "template": 3,
    "command": 4,
    "xml": 5,
    "html": 6,
    "unknown": 7,
}


def prioritise(points: Iterable[InjectionPoint], wanted_hints: Iterable[str] = ()) -> list[InjectionPoint]:
    """Order points so the most likely sinks for a detector run first."""
    wanted = {hint.lower() for hint in wanted_hints}
    location_rank = {"query": 0, "form": 1, "json": 2, "multipart": 3, "path": 4, "header": 5, "cookie": 6}

    def key(point: InjectionPoint) -> tuple[int, int, int, str]:
        hint_rank = HINT_PRIORITY.get(point.hint, 8)
        if wanted:
            hint_rank = 0 if point.hint in wanted else hint_rank + 10
        return (hint_rank, location_rank.get(point.location, 9), 0, point.identity_key())

    return sorted(points, key=key)


def encode_payload(payload: str, *, context: str = "query") -> str:
    """Encode a vector for the carrier it travels in."""
    if context in ("query", "path", "url"):
        return quote(payload, safe="")
    return payload


__all__ = [
    "HINT_PRIORITY",
    "INJECTABLE_HEADERS",
    "InjectionPoint",
    "RequestSpec",
    "SINK_HINTS",
    "Surface",
    "classify_hint",
    "discover_json_endpoints",
    "discover_js_routes",
    "discover_surface",
    "encode_payload",
    "points_from_cookies",
    "points_from_forms",
    "points_from_headers",
    "points_from_json",
    "points_from_openapi",
    "points_from_openapi_urls",
    "points_from_path",
    "points_from_url",
    "prioritise",
]
