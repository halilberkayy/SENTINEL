"""Seed the attack surface from files: OpenAPI / Swagger, HAR, Burp Suite XML.

Crawling finds what a page links to. An API description or a recorded browsing
session lists what the application actually accepts, including JSON bodies and
POST endpoints no page links to. ``load_seed_file`` turns such a file into
injection points; the engine hands them to every module through surface
discovery, filtered by the scan scope like any other request.

    sentinel --url https://api.example.com --import openapi.yaml --import session.har
"""

from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET  # noqa: S405 - only used to build the tree; parsing is pyexpat below
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse, urlunparse
from xml.parsers import expat

import yaml  # type: ignore[import-untyped]

from .injection import InjectionPoint, classify_hint, points_from_json, points_from_openapi, points_from_url

MAX_IMPORT_BYTES = 20 * 1024 * 1024
MAX_IMPORT_REQUESTS = 2000


class ImportFormatError(ValueError):
    """The file is not an OpenAPI document, a HAR file or a Burp XML export."""


def _strip_query(url: str) -> str:
    return urlunparse(urlparse(url)._replace(query="", fragment=""))


def points_from_request(method: str, url: str, content_type: str, body: str) -> list[InjectionPoint]:
    """Injection points for one recorded request: its query string and its body."""
    method = (method or "GET").upper()
    points = points_from_url(url)
    for point in points:
        point.method = method
    target = _strip_query(url)
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if not body or method in {"GET", "HEAD", "OPTIONS"}:
        return points
    if mime.endswith("json") or mime.endswith("+json"):
        try:
            document = json.loads(body)
        except ValueError:
            return points
        if isinstance(document, dict):
            points.extend(points_from_json(document, target, method))
    elif mime in {"application/x-www-form-urlencoded", ""}:
        form = dict(parse_qsl(body, keep_blank_values=True))
        points.extend(
            InjectionPoint(
                name=name,
                location="form",
                method=method,
                url=target,
                original_value=value,
                hint=classify_hint(name),
                form=dict(form),
                content_type="application/x-www-form-urlencoded",
            )
            for name, value in form.items()
        )
    return points


def points_from_har(document: dict[str, Any]) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []
    for entry in (document.get("log") or {}).get("entries", [])[:MAX_IMPORT_REQUESTS]:
        request = entry.get("request") or {}
        post = request.get("postData") or {}
        body = post.get("text") or ""
        if not body and post.get("params"):
            body = "&".join(f"{p.get('name', '')}={p.get('value', '')}" for p in post["params"])
        points.extend(
            points_from_request(request.get("method", "GET"), request.get("url", ""), post.get("mimeType", ""), body)
        )
    return points


def _parse_raw_request(raw: str, url: str) -> tuple[str, str, str]:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    content_type = ""
    for line in head.split("\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-type":
            content_type = value.strip()
    method = head.split(" ", 1)[0] if head else "GET"
    return method, content_type, body


def _refuse_entities(*_args: Any) -> None:
    raise ImportFormatError("XML with entity declarations or external entities is refused.")


def _safe_xml(text: str) -> ET.Element:
    """Parse with entity declarations and external references refused at the parser level.

    The same guard defusedxml applies: no entity expansion (billion laughs) and
    no external entity resolution (XXE), whatever the document's encoding.
    """
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.EntityDeclHandler = _refuse_entities
    parser.UnparsedEntityDeclHandler = _refuse_entities
    parser.ExternalEntityRefHandler = _refuse_entities
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(text, True)
        return builder.close()
    except expat.ExpatError as exc:
        raise ImportFormatError(f"Not well-formed XML: {exc}") from exc


def points_from_burp_xml(text: str) -> list[InjectionPoint]:
    """Burp Suite "Save items" export. Entity declarations are refused (XXE, entity expansion)."""
    root = _safe_xml(text)
    points: list[InjectionPoint] = []
    for item in root.findall("item")[:MAX_IMPORT_REQUESTS]:
        url = (item.findtext("url") or "").strip()
        request = item.find("request")
        if not url or request is None or request.text is None:
            continue
        raw = request.text
        if request.get("base64") == "true":
            raw = base64.b64decode(raw).decode("utf-8", "replace")
        method, content_type, body = _parse_raw_request(raw, url)
        points.extend(points_from_request(item.findtext("method") or method, url, content_type, body))
    return points


def load_seed_file(path: str | Path, base_url: str) -> tuple[list[InjectionPoint], list[str]]:
    """Injection points and routes from one file. The format is detected from the content."""
    file = Path(path)
    if file.stat().st_size > MAX_IMPORT_BYTES:
        raise ImportFormatError(f"{file} is larger than {MAX_IMPORT_BYTES // (1024 * 1024)} MB.")
    text = file.read_text(encoding="utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("<"):
        return points_from_burp_xml(text), []
    try:
        document = json.loads(text) if stripped.startswith(("{", "[")) else yaml.safe_load(text)
    except (ValueError, yaml.YAMLError) as exc:
        raise ImportFormatError(f"{file}: not JSON, YAML or XML ({exc}).") from exc
    if not isinstance(document, dict):
        raise ImportFormatError(f"{file}: expected an object at the top level.")
    if "openapi" in document or "swagger" in document:
        return points_from_openapi(document, base_url)
    if isinstance(document.get("log"), dict) and "entries" in document["log"]:
        return points_from_har(document), []
    raise ImportFormatError(f"{file}: not an OpenAPI document, a HAR file or a Burp XML export.")
