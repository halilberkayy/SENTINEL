"""Unit tests for Blue Team SIEM/WAF/Nginx rule generator, access log threat analyzer, and upgraded HardeningAnalyzer."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from sentinel_dast.blueteam.detection_rules import generate_defensive_rules
from sentinel_dast.blueteam.hardening import HardeningAnalyzer
from sentinel_dast.blueteam.log_analyzer import analyze_access_logs


def test_generate_defensive_rules_sigma_modsec_and_nginx():
    findings = [
        {"title": "SQL Injection on /login", "cwe_id": "CWE-89", "severity": "high"},
        {"title": "Reflected XSS in search", "cwe_id": "CWE-79", "severity": "medium"},
        {"title": "SSRF metadata exposure", "cwe_id": "CWE-918", "severity": "critical"},
        {"title": "Cookie Missing SameSite", "type": "insecure_cookie", "severity": "medium"},
    ]
    bundle = generate_defensive_rules(findings, target="https://app.example.com")
    assert set(bundle["categories_covered"]) == {"sqli", "xss", "ssrf"}
    assert len(bundle["sigma_rules"]) == 3
    assert "logsource:\n    category: webserver" in bundle["sigma_rules"][0]["yaml"]
    assert "SecRule ARGS|ARGS_NAMES|REQUEST_URI" in bundle["modsecurity_rules"]
    assert "proxy_cookie_flags ~ secure httponly samesite=lax;" in bundle["nginx_hardening"]
    assert "Strict-Transport-Security" in bundle["nginx_hardening"]


def test_access_log_analyzer_detects_attacks_bots_and_bruteforce():
    logs = [
        '203.0.113.50 - - [09/Dec/2026:02:10:00 +0000] "GET /login?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
        '203.0.113.50 - - [09/Dec/2026:02:10:01 +0000] "GET /../../etc/passwd HTTP/1.1" 404 210 "-" "curl/8.0"',
        '198.51.100.9 - - [09/Dec/2026:02:10:02 +0000] "GET /proxy?url=http://169.254.169.254/latest/meta-data HTTP/1.1" 403 100 "-" "Mozilla/5.0"',
        json.dumps(
            {
                "remote_addr": "198.51.100.12",
                "method": "GET",
                "uri": "/.env",
                "status": 404,
                "user_agent": "Mozilla/5.0",
            }
        ),
    ]
    # Add brute-force 401 burst from 192.0.2.77
    for i in range(6):
        logs.append(
            f'192.0.2.77 - - [09/Dec/2026:02:11:0{i} +0000] "POST /api/login HTTP/1.1" 401 64 "-" "Mozilla/5.0"'
        )

    report = analyze_access_logs("\n".join(logs), brute_force_threshold=5)
    assert report["lines_parsed"] == 10
    assert report["unique_ips"] == 4
    cats = {a["category"] for a in report["alerts"]}
    assert "sqli" in cats
    assert "path_traversal" in cats
    assert "ssrf" in cats
    assert "webshell_or_secret_probe" in cats
    assert "scanner_user_agent" in cats
    assert "brute_force_burst" in cats
    assert "deny 203.0.113.50;" in report["mitigation_commands"]["nginx_deny"]
    assert "sudo ufw deny from 192.0.2.77 to any" in report["mitigation_commands"]["ufw_block"]


@pytest.mark.asyncio
async def test_hardening_sri_https_redirect_and_security_txt():
    analyzer = HardeningAnalyzer()

    # 1. SRI check
    html_missing = '<html><head><script src="https://cdn.example.net/lib.js"></script></head></html>'
    sri_warn = analyzer._check_sri(html_missing, "app.example.com")
    assert len(sri_warn) == 1
    assert sri_warn[0].status == "warn"

    html_ok = '<html><head><script src="https://cdn.example.net/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script></head></html>'
    sri_pass = analyzer._check_sri(html_ok, "app.example.com")
    assert len(sri_pass) == 1
    assert sri_pass[0].status == "pass"

    # 2. HTTP -> HTTPS redirect check
    mock_resp = AsyncMock()
    mock_resp.status = 301
    mock_resp.headers = {"Location": "https://app.example.com/"}
    mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_resp.__aexit__ = AsyncMock(return_value=False)
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_resp)

    redir_checks = await analyzer._check_https_redirect(mock_session, "app.example.com")
    assert len(redir_checks) == 1
    assert redir_checks[0].status == "pass"

    # 3. security.txt check
    sec_resp = AsyncMock()
    sec_resp.status = 200
    sec_resp.text = AsyncMock(return_value="Contact: mailto:security@app.example.com\nExpires: 2027-01-01T00:00:00Z\n")
    sec_resp.__aenter__ = AsyncMock(return_value=sec_resp)
    sec_resp.__aexit__ = AsyncMock(return_value=False)
    mock_session.get = MagicMock(return_value=sec_resp)

    sec_checks = await analyzer._check_security_txt(mock_session, "https://app.example.com")
    assert len(sec_checks) == 1
    assert sec_checks[0].status == "pass"
