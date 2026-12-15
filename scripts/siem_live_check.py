#!/usr/bin/env python3
"""Check SIEM export and the generated Sigma rules against a real Elasticsearch.

    pip install pysigma pysigma-backend-elasticsearch     # for the Sigma part
    python scripts/benchmark.py --json bench.json          # proven payloads first
    python scripts/siem_live_check.py --bench-json bench.json --markdown siem.md

Starts Elasticsearch in Docker (security on, random password, bound to
127.0.0.1) and runs two checks:

1. Export: findings go through ``export_findings`` with an API key into the
   default data stream, are read back, and a wrong key must be reported.
2. Sigma: the lab receives the proven payloads and ordinary requests through
   aiohttp (the client the scanner uses, so the encoding in the log is real).
   The lab's raw access log is indexed, every generated Sigma rule is compiled
   by pySigma's Elasticsearch backend (``cs-uri-query`` mapped to ``url.query``)
   and run as a query. Each attack should match its category's rule; ordinary
   requests should match none.

Skips the Sigma part, with a note, when pySigma is not installed.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from benchmark import LabServer, _free_port  # noqa: E402

from sentinel_dast.blueteam.detection_rules import (  # noqa: E402
    _CATEGORY_SIGMA_TEMPLATES,
    _render_sigma_yaml,
)
from sentinel_dast.core.siem import export_findings  # noqa: E402

IMAGE = "docker.elastic.co/elasticsearch/elasticsearch:9.5.7"
SIGMA_INDEX = "sentinel-sigma-check"

# Lab endpoint and parameter per category (GET payloads only: a Sigma rule on
# cs-uri-query cannot see a POST body, which is why XXE is not in this table).
TARGETS: dict[str, tuple[str, str]] = {
    "xss": ("/vuln/xss", "q"),
    "sqli": ("/vuln/sqli", "id"),
    "cmd_injection": ("/vuln/cmd", "host"),
    "path_traversal": ("/vuln/lfi", "file"),
    "open_redirect": ("/vuln/redirect", "next"),
    "ssti": ("/vuln/ssti", "name"),
    "ssrf": ("/vuln/fetch", "url"),
    "nosqli": ("/vuln/nosql", "user"),
    "crlf": ("/vuln/lang", "lang"),
}
BENIGN: list[tuple[str, str, dict[str, str]]] = [
    ("search", "/vuln/xss", {"q": "laptop bag"}),
    ("apostrophe in a name", "/vuln/xss", {"q": "O'Reilly books"}),
    ("numeric id", "/vuln/sqli", {"id": "42"}),
    ("relative redirect", "/vuln/redirect", {"next": "/account"}),
    ("document name", "/vuln/lfi", {"file": "about.txt"}),
    ("host name", "/vuln/cmd", {"host": "example.com"}),
    ("person name", "/vuln/ssti", {"name": "Ada Lovelace"}),
    ("language code", "/vuln/lang", {"lang": "en-US"}),
    ("user lookup", "/vuln/nosql", {"user": "alice"}),
    ("price with a dollar sign", "/vuln/xss", {"q": "under $50"}),
    ("feed URL", "/vuln/fetch", {"url": "https://feeds.lab.test/news.xml"}),
]


# ── Elasticsearch in Docker ────────────────────────────────────────────
def _docker(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("docker")
    if binary is None:
        raise RuntimeError("docker is not on PATH")
    return subprocess.run([binary, *args], check=check, capture_output=True, text=True)  # noqa: S603


class Elastic:
    def __init__(self, image: str) -> None:
        self.image = image
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.password = secrets.token_urlsafe(18)
        self.name = f"sentinel-es-{secrets.token_hex(3)}"
        token = base64.b64encode(f"elastic:{self.password}".encode()).decode()
        self.basic = {"Authorization": f"Basic {token}"}

    def __enter__(self) -> Elastic:
        _docker(
            "run", "-d", "--rm", "--name", self.name,
            "-p", f"127.0.0.1:{self.port}:9200",
            "-e", "discovery.type=single-node",
            "-e", "xpack.security.enabled=true",
            "-e", "xpack.security.http.ssl.enabled=false",
            "-e", f"ELASTIC_PASSWORD={self.password}",
            "-e", "ES_JAVA_OPTS=-Xms512m -Xmx512m",
            self.image,
            check=True,
        )  # fmt: skip
        return self

    def __exit__(self, *exc: object) -> None:
        _docker("stop", "-t", "5", self.name)

    async def call(self, session: aiohttp.ClientSession, method: str, path: str, **kwargs: Any) -> Any:
        headers = {**self.basic, **kwargs.pop("headers", {})}
        async with session.request(method, self.url + path, headers=headers, **kwargs) as response:
            text = await response.text()
            return response.status, (json.loads(text) if text.strip().startswith(("{", "[")) else text)

    async def wait(self, session: aiohttp.ClientSession) -> str:
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                status, body = await self.call(session, "GET", "/")
                if status == 200:
                    return str(body["version"]["number"])
            except (aiohttp.ClientError, OSError):
                pass
            await asyncio.sleep(3)
        raise RuntimeError("Elasticsearch did not come up")


# ── 1. Export ──────────────────────────────────────────────────────────
def _sample_results() -> list[dict[str, Any]]:
    return [
        {
            "module_name": "xss_scanner",
            "vulnerabilities": [
                {
                    "title": "Reflected XSS in query parameter 'q'",
                    "type": "xss_reflected",
                    "severity": "high",
                    "cwe_id": "CWE-79",
                    "cvss_score": 6.1,
                    "evidence": {"url": "https://app.example.com/search?q=1", "payload": "<svg onload=1>"},
                },
                {
                    "title": "Missing Content-Security-Policy",
                    "type": "missing_header",
                    "severity": "low",
                    "evidence": {"url": "https://app.example.com/"},
                },
            ],
        }
    ]


async def check_export(es: Elastic, session: aiohttp.ClientSession) -> dict[str, Any]:
    status, key = await es.call(
        session, "POST", "/_security/api_key", json={"name": "sentinel-check", "expiration": "1h"}
    )
    if status != 200:
        return {"ok": False, "error": f"could not create an API key (HTTP {status})"}
    scan_id = f"live-{secrets.token_hex(4)}"
    env = {"SENTINEL_ELASTIC_URL": es.url, "SENTINEL_ELASTIC_API_KEY": key["encoded"]}
    outcome = await export_findings(_sample_results(), "https://app.example.com", scan_id, env)
    wrong = await export_findings(
        _sample_results(), "https://app.example.com", scan_id, {**env, "SENTINEL_ELASTIC_API_KEY": "d3Jvbmc6a2V5"}
    )
    await es.call(session, "POST", "/logs-sentinel.findings-default/_refresh")
    _, found = await es.call(
        session,
        "POST",
        "/logs-sentinel.findings-default/_search",
        json={"query": {"term": {"sentinel.scan_id": scan_id}}, "size": 10},
    )
    hits = [h["_source"] for h in found.get("hits", {}).get("hits", [])]
    _, stream = await es.call(session, "GET", "/_data_stream/logs-sentinel.findings-default")
    urls = sorted(h.get("url", {}).get("full", "") for h in hits)
    return {
        "ok": outcome.get("elastic") == "sent 2" and len(hits) == 2 and wrong.get("elastic", "").startswith("failed"),
        "export": outcome.get("elastic"),
        "wrong_key": wrong.get("elastic"),
        "read_back": len(hits),
        "data_stream": [s["name"] for s in stream.get("data_streams", [])],
        "urls": urls,
    }


# ── 2. Sigma ───────────────────────────────────────────────────────────
def _sigma_queries() -> dict[str, str] | str:
    try:
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.collection import SigmaCollection
        from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
        from sigma.processing.transformations import FieldMappingTransformation
    except ImportError:
        return "pySigma is not installed (pip install pysigma pysigma-backend-elasticsearch)"
    pipeline = ProcessingPipeline(
        name="sentinel webserver logs",
        priority=20,
        items=[
            ProcessingItem(
                identifier="cs-uri-query",
                transformation=FieldMappingTransformation({"cs-uri-query": "url.query"}),
            )
        ],
    )
    backend = LuceneBackend(processing_pipeline=pipeline)
    queries = {}
    for key, template in _CATEGORY_SIGMA_TEMPLATES.items():
        collection = SigmaCollection.from_yaml(_render_sigma_yaml(key, template, "lab"))
        queries[key] = backend.convert(collection)[0]
    return queries


async def _replay(lab_base: str, bench: dict[str, Any]) -> list[dict[str, Any]]:
    from benchmarks.lab_app import ACCESS_LOG

    ACCESS_LOG.clear()
    sent: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    async with aiohttp.ClientSession() as session:
        for result in bench.get("purple", {}).get("results", []):
            category, payload = result.get("category"), result.get("payload") or ""
            if category not in TARGETS or not payload or (category, payload) in seen:
                continue
            seen.add((category, payload))
            path, param = TARGETS[category]
            # The CRLF payload is stored encoded, as the scanner puts it on the wire.
            url = f"{lab_base}{path}?{param}={payload}" if category == "crlf" else f"{lab_base}{path}"
            params = None if category == "crlf" else {param: payload}
            async with session.get(url, params=params, allow_redirects=False) as response:
                await response.read()
            sent.append({"kind": "attack", "label": f"{category}: {payload[:50]}", "category": category})
        for label, path, params in BENIGN:
            async with session.get(lab_base + path, params=params, allow_redirects=False) as response:
                await response.read()
            sent.append({"kind": "benign", "label": label, "category": None})
    if len(ACCESS_LOG) != len(sent):
        raise RuntimeError(f"expected {len(sent)} log lines, got {len(ACCESS_LOG)}")
    for item, line in zip(sent, ACCESS_LOG, strict=True):
        request_target = line.split('"', 2)[1].split(" ")[1]
        item["logged"] = request_target
        item["query"] = urlsplit(request_target).query
    return sent


async def check_sigma(es: Elastic, session: aiohttp.ClientSession, bench: dict[str, Any]) -> dict[str, Any]:
    queries = _sigma_queries()
    if isinstance(queries, str):
        return {"skipped": queries}
    with LabServer() as lab:
        requests = await _replay(lab.base, bench)

    await es.call(
        session,
        "PUT",
        f"/{SIGMA_INDEX}",
        json={"mappings": {"properties": {"url": {"properties": {"query": {"type": "keyword"}}}}}},
    )
    lines = []
    for index, item in enumerate(requests):
        lines.append(json.dumps({"index": {"_id": str(index)}}))
        lines.append(json.dumps({"url": {"query": item["query"]}}))
    await es.call(
        session,
        "POST",
        f"/{SIGMA_INDEX}/_bulk?refresh=true",
        data="\n".join(lines) + "\n",
        headers={"Content-Type": "application/x-ndjson"},
    )
    matched_by: dict[int, list[str]] = {i: [] for i in range(len(requests))}
    errors = {}
    for category, query in queries.items():
        status, body = await es.call(
            session,
            "POST",
            f"/{SIGMA_INDEX}/_search",
            json={"size": 100, "query": {"query_string": {"query": query}}},
        )
        if status != 200:
            errors[category] = str(body)[:200]
            continue
        for hit in body["hits"]["hits"]:
            matched_by[int(hit["_id"])].append(category)
    for index, item in enumerate(requests):
        item["rules"] = matched_by[index]
        item["detected"] = item["category"] in item["rules"] if item["kind"] == "attack" else bool(item["rules"])
    attacks = [r for r in requests if r["kind"] == "attack"]
    benign = [r for r in requests if r["kind"] == "benign"]
    return {
        "attacks_detected": sum(r["detected"] for r in attacks),
        "attacks": len(attacks),
        "benign_flagged": sum(r["detected"] for r in benign),
        "benign": len(benign),
        "query_errors": errors,
        "requests": requests,
    }


def _markdown(version: str, export: dict[str, Any], sigma: dict[str, Any]) -> str:
    out = [f"Elasticsearch {version}.", ""]
    out.append(
        f"- Export: {export.get('export')}, read back {export.get('read_back')}, wrong key: "
        f"{export.get('wrong_key')}, data stream {', '.join(export.get('data_stream', [])) or '-'}"
    )
    if "skipped" in sigma:
        out.append(f"- Sigma: skipped ({sigma['skipped']})")
        return "\n".join(out) + "\n"
    out.append(
        f"- Sigma (pySigma, Lucene): attacks detected {sigma['attacks_detected']}/{sigma['attacks']}, "
        f"ordinary requests flagged {sigma['benign_flagged']}/{sigma['benign']}"
    )
    out += ["", "| Request | Kind | Logged query | Matching rules |", "|---|---|---|---|"]
    for item in sigma["requests"]:
        query = item["query"].replace("|", "\\|")[:70]
        label = item["label"].replace("|", "\\|")
        out.append(f"| {label} | {item['kind']} | `{query}` | {', '.join(item['rules']) or '-'} |")
    return "\n".join(out) + "\n"


async def run(args: argparse.Namespace) -> int:
    bench = json.loads(args.bench_json.read_text(encoding="utf-8"))
    with Elastic(args.image) as es:
        async with aiohttp.ClientSession() as session:
            version = await es.wait(session)
            export = await check_export(es, session)
            sigma = await check_sigma(es, session, bench)
    table = _markdown(version, export, sigma)
    print(table)
    if args.json:
        args.json.write_text(json.dumps({"version": version, "export": export, "sigma": sigma}, indent=2))
    if args.markdown:
        args.markdown.write_text(table, encoding="utf-8")
    if not export.get("ok"):
        return 1
    if "skipped" not in sigma:
        if sigma["query_errors"] or (
            args.min_detected and sigma["attacks_detected"] / max(sigma["attacks"], 1) < args.min_detected
        ):
            return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench-json", type=Path, required=True, help="output of scripts/benchmark.py --json")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--min-detected", type=float, default=None, help="exit 1 below this Sigma detection share")
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
