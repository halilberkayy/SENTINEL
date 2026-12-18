"""SSRF, XXE, NoSQL injection and CRLF: lab twins, scanner fixes and blue-team rules."""

from __future__ import annotations

import re

import pytest

from sentinel_dast.blueteam.detection_rules import (
    _CATEGORY_SIGMA_TEMPLATES,
    _classify_finding_key,
    sigma_keywords,
)
from sentinel_dast.blueteam.log_analyzer import analyze_access_logs
from sentinel_dast.blueteam.purple_loop import evaluate_detection
from sentinel_dast.core.proof import Response
from sentinel_dast.modules.crlf_scanner import _injected_header_present


@pytest.mark.parametrize(
    "finding,expected",
    [
        ({"title": "SSRF to internal resource (file:// scheme accepted)", "type": "ssrf"}, "ssrf"),
        ({"title": "NoSQL Injection (operator accepted)", "type": "nosql_injection"}, "nosqli"),
        ({"title": "CRLF injection into a response header", "type": "crlf_injection"}, "crlf"),
        ({"title": "Open source library disclosure", "type": "info"}, None),
        ({"title": "Remote code execution (RCE) via upload", "type": "upload"}, "cmd_injection"),
        ({"title": "Error-based SQL Injection", "type": "sql_injection"}, "sqli"),
    ],
)
def test_classifier_does_not_match_substrings(finding, expected):
    assert _classify_finding_key(finding) == expected


def test_sigma_keywords_cover_raw_encoded_logs():
    keywords = sigma_keywords(_CATEGORY_SIGMA_TEMPLATES["ssti"])
    assert "{{" in keywords and "%7B%7B" in keywords


def test_every_modsec_pattern_compiles_in_python():
    for template in _CATEGORY_SIGMA_TEMPLATES.values():
        re.compile(template["modsec_rx"])


def _clf(path: str) -> str:
    return f'127.0.0.1 - - [15/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 200 12 "-" "curl/8"'


@pytest.mark.parametrize(
    "path,category",
    [
        ("/fetch?url=file%3A%2F%2F%2Fetc%2Fpasswd", "ssrf"),
        ("/fetch?url=http%3A%2F%2F127.0.0.1%3A2375%2Fversion", "ssrf"),
        ("/users?user=%7B%22%24ne%22%3A%20null%7D", "nosqli"),
        ("/lang?lang=en%0D%0ASet-Cookie%3A%20a%3D1", "crlf"),
    ],
)
def test_log_analyzer_and_purple_catch_new_classes(path, category):
    assert category in str(analyze_access_logs(_clf(path)))
    payload = {
        "ssrf": "file:///etc/passwd" if "file" in path else "http://127.0.0.1:2375/version",
        "nosqli": '{"$ne": null}',
        "crlf": "en\r\nSet-Cookie: a=1",
    }[category]
    title = {"ssrf": "SSRF", "nosqli": "NoSQL Injection", "crlf": "CRLF injection"}[category]
    report = evaluate_detection([{"title": title, "type": category, "evidence": {"payload": payload}}], _clf(path))
    result = report.to_dict()["results"][0]
    assert result["log_analyzer"] and result["sigma"] and result["modsecurity"], result


def _response(headers: dict[str, str]) -> Response:
    return Response(status=200, headers=headers, body="ok")


def test_injected_header_counts_only_with_its_value():
    payload = "%0d%0aSentinel-Probe:%20crlf-ok"
    assert _injected_header_present(_response({"sentinel-probe": "crlf-ok"}), payload, _response({}))
    assert not _injected_header_present(_response({"sentinel-probe": "other"}), payload, _response({}))
    assert not _injected_header_present(
        _response({"Sentinel-Probe": "crlf-ok"}), payload, _response({"Sentinel-Probe": "crlf-ok"})
    )


@pytest.fixture(scope="module")
def lab():
    from fastapi.testclient import TestClient

    from benchmarks.lab_app import app

    return TestClient(app, base_url="http://127.0.0.1")


def test_lab_nosql_twins(lab):
    assert "carol" in lab.get("/vuln/nosql", params={"user": '{"$ne": null}'}).text
    assert "No match" in lab.get("/safe/nosql", params={"user": '{"$ne": null}'}).text


def test_lab_crlf_twins(lab):
    assert lab.get("/vuln/lang", params={"lang": "en\r\nX-Lab: 1"}).headers.get("x-lab") == "1"
    assert "x-lab" not in lab.get("/safe/lang", params={"lang": "en\r\nX-Lab: 1"}).headers
    assert lab.get("/safe/lang", params={"lang": "en嘊嘍X-Lab: 1"}).status_code == 200


def test_lab_xxe_safe_twin_refuses_dtds(lab):
    body = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/hosts">]><a>&e;</a>'
    assert lab.post("/safe/xml", content=body, headers={"Content-Type": "application/xml"}).status_code == 400


def test_lab_ssrf_safe_twin_never_fetches(lab):
    assert "allow-list" in lab.get("/safe/fetch", params={"url": "file:///etc/hosts"}).text


def test_modsecurity_rules_use_severities_the_engine_accepts():
    from sentinel_dast.blueteam.detection_rules import _render_modsecurity_rule

    allowed = {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
    for key, template in _CATEGORY_SIGMA_TEMPLATES.items():
        rule = _render_modsecurity_rule(key, template)
        severity = re.search(r"severity:'([A-Z]+)'", rule).group(1)
        assert severity in allowed, (key, severity)
        assert rule.isascii(), key


def test_purple_sample_request_is_the_logged_line():
    path = "/users?user=%7B%22%24ne%22%3A%20null%7D"
    finding = {"title": "NoSQL Injection", "type": "nosql_injection", "evidence": {"payload": '{"$ne": null}'}}
    result = evaluate_detection([finding], _clf(path)).to_dict()["results"][0]
    assert result["sample_request"] == path


def test_sigma_keywords_carry_both_escape_spellings():
    keywords = sigma_keywords(_CATEGORY_SIGMA_TEMPLATES["crlf"])
    assert {"%0d", "%0D", "%0a", "%0A"} <= set(keywords)
    assert "%7B%7B" in sigma_keywords(_CATEGORY_SIGMA_TEMPLATES["ssti"])
    assert "%7b%7b" in sigma_keywords(_CATEGORY_SIGMA_TEMPLATES["ssti"])
