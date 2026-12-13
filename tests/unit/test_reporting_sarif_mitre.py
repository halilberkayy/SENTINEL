"""SARIF 2.1.0 output and MITRE ATT&CK mapping.

Both modules turn scan results into files other tools ingest (GitHub code
scanning, ATT&CK Navigator), so the tests pin the structure those tools read.
"""

import copy
import json

import pytest

from sentinel_dast.reporting.mitre_attack_mapper import (
    KILL_CHAIN_PHASES,
    TACTICS,
    VULN_TO_TECHNIQUE,
    MITREAttackMapper,
)
from sentinel_dast.reporting.sarif_formatter import SARIFFormatter, format_as_sarif

TARGET = "https://app.example.test/"

XSS = {
    "type": "xss",
    "title": "Reflected XSS in q",
    "description": "The q parameter is reflected without encoding.",
    "severity": "High",
    "cwe_id": "CWE-79",
    "cvss_score": 6.1,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "remediation": "Encode output for the HTML context.",
    "references": ["https://owasp.org/www-community/attacks/xss/"],
    "evidence": {"url": "https://app.example.test/search", "parameter": "q", "payload": "<svg onload=alert(1)>"},
}
SQLI = {
    "type": "sql_injection",
    "title": "Boolean SQLi in id",
    "severity": "critical",
    "cwe_id": "CWE-89",
    "evidence": {"url": "https://app.example.test/item", "parameter": "id"},
}
HEADER = {
    "type": "missing_security_header",
    "title": "No HSTS",
    "severity": "low",
    "evidence": {},
}


def _scan(*results):
    return {"url": TARGET, "timestamp": "2026-12-13T10:00:00+00:00", "modules": ["xss"], "results": list(results)}


def _run(scan_data):
    report = json.loads(SARIFFormatter().format_report(scan_data))
    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith("sarif-2.1.0.json")
    assert len(report["runs"]) == 1
    return report["runs"][0]


# ── SARIF ─────────────────────────────────────────────────────────────


class TestSarifStructure:
    def test_empty_scan_is_valid_sarif(self):
        run = _run({"url": TARGET, "results": []})
        assert run["results"] == []
        assert run["tool"]["driver"]["rules"] == []
        assert run["tool"]["driver"]["name"] == "SENTINEL"
        assert run["artifacts"][0]["location"]["uri"] == TARGET
        assert run["artifacts"][0]["properties"]["host"] == "app.example.test"

    def test_severity_maps_to_level(self):
        vulns = [
            {"type": f"t{i}", "severity": sev, "evidence": {}}
            for i, sev in enumerate(["critical", "HIGH", "medium", "low", "info", "weird"])
        ]
        run = _run(_scan({"module": "m", "vulnerabilities": vulns}))
        assert [r["level"] for r in run["results"]] == ["error", "error", "warning", "note", "note", "warning"]

    def test_rules_are_deduplicated_by_cwe_then_type(self):
        second_xss = {**XSS, "evidence": {"url": "https://app.example.test/other", "parameter": "x"}}
        run = _run(_scan({"module": "xss", "vulnerabilities": [XSS, second_xss, HEADER]}))
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert rule_ids == ["WVS-CWE-79", "WVS-MISSING_SECURITY_HEADER"]
        assert len(run["results"]) == 3

    def test_rule_index_points_at_the_matching_rule(self):
        run = _run(_scan({"module": "a", "vulnerabilities": [HEADER, XSS]}, {"module": "b", "vulnerabilities": [SQLI]}))
        rules = run["tool"]["driver"]["rules"]
        for result in run["results"]:
            assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert sorted(r["ruleIndex"] for r in run["results"]) == [0, 1, 2]

    def test_rule_carries_cwe_relationship_score_and_help(self):
        run = _run(_scan({"module": "xss", "vulnerabilities": [XSS]}))
        rule = run["tool"]["driver"]["rules"][0]
        assert rule["relationships"][0]["target"]["id"] == "CWE-79"
        assert rule["properties"]["security-severity"] == "6.1"
        assert rule["helpUri"] == XSS["references"][0]
        assert "A05:2025-Injection" in rule["properties"]["tags"]
        assert "critical" in rule["properties"]["tags"]
        assert "cwe.mitre.org/data/definitions/79.html" in rule["help"]["markdown"]
        assert "Vector: `CVSS:3.1" in rule["help"]["markdown"]

    def test_security_severity_falls_back_to_severity(self):
        run = _run(_scan({"module": "m", "vulnerabilities": [SQLI, HEADER]}))
        scores = {r["id"]: r["properties"]["security-severity"] for r in run["tool"]["driver"]["rules"]}
        assert scores == {"WVS-CWE-89": "9.5", "WVS-MISSING_SECURITY_HEADER": "2.5"}

    def test_help_uri_defaults(self):
        run = _run(_scan({"module": "m", "vulnerabilities": [SQLI, HEADER]}))
        uris = {r["id"]: r["helpUri"] for r in run["tool"]["driver"]["rules"]}
        assert uris["WVS-CWE-89"] == "https://cwe.mitre.org/data/definitions/89.html"
        assert uris["WVS-MISSING_SECURITY_HEADER"].startswith("https://owasp.org/")

    def test_result_location_fixes_and_code_flow(self):
        run = _run(_scan({"module": "xss", "vulnerabilities": [XSS, SQLI]}))
        xss, sqli = run["results"]

        location = xss["locations"][0]
        assert location["physicalLocation"]["artifactLocation"]["uri"] == "https://app.example.test/search"
        assert location["physicalLocation"]["region"]["snippet"]["text"] == "<svg onload=alert(1)>"
        assert location["logicalLocations"][0]["fullyQualifiedName"] == "https://app.example.test/search?q"
        assert xss["fixes"][0]["description"]["text"] == XSS["remediation"]
        assert len(xss["codeFlows"][0]["threadFlows"][0]["locations"]) == 3
        assert "**Payload:**" in xss["message"]["markdown"]

        # No payload: no code flow, no fix without remediation.
        assert "codeFlows" not in sqli
        assert "fixes" not in sqli
        assert sqli["locations"][0]["logicalLocations"][0]["name"] == "id"

    def test_fingerprint_is_stable_and_distinguishes_parameters(self):
        first = _run(_scan({"module": "xss", "vulnerabilities": [XSS]}))["results"][0]
        again = _run(_scan({"module": "xss", "vulnerabilities": [copy.deepcopy(XSS)]}))["results"][0]
        other = {**XSS, "evidence": {**XSS["evidence"], "parameter": "page"}}
        different = _run(_scan({"module": "xss", "vulnerabilities": [other]}))["results"][0]

        fp = first["fingerprints"]["primaryLocationLineHash"]
        assert fp == again["fingerprints"]["primaryLocationLineHash"]
        assert fp != different["fingerprints"]["primaryLocationLineHash"]
        assert first["partialFingerprints"]["primaryLocationLineHash"] == fp[:16]

    def test_invocation_and_automation_details(self):
        run = _run(_scan({"module": "xss", "vulnerabilities": [XSS]}))
        invocation = run["invocations"][0]
        assert invocation["executionSuccessful"] is True
        assert invocation["startTimeUtc"] == "2026-12-13T10:00:00+00:00"
        assert invocation["endTimeUtc"].endswith("+00:00")
        assert invocation["properties"]["modules_executed"] == ["xss"]
        assert run["automationDetails"]["id"].startswith("web-vulnerability-scan/")

    def test_format_as_sarif_matches_the_class(self):
        report = json.loads(format_as_sarif(_scan({"module": "xss", "vulnerabilities": [XSS]})))
        assert report["runs"][0]["results"][0]["ruleId"] == "WVS-CWE-79"


class TestSarifInputShapes:
    def test_engine_results_keep_their_module_name(self):
        """ScanEngine.export_results passes ScanResult.__dict__, which uses module_name."""
        run = _run(_scan({"module_name": "sqli_scanner", "vulnerabilities": [SQLI]}))
        assert run["results"][0]["properties"]["module"] == "sqli_scanner"

    def test_dashboard_results_keep_their_module(self):
        run = _run(_scan({"module": "xss", "vulnerabilities": [XSS]}))
        assert run["results"][0]["properties"]["module"] == "xss"

    def test_input_is_not_mutated(self):
        scan = _scan({"module": "xss", "vulnerabilities": [copy.deepcopy(XSS)]})
        before = copy.deepcopy(scan)
        SARIFFormatter().format_report(scan)
        assert scan == before

    def test_chain_finding_with_list_evidence(self):
        """ChainAnalyzer stores evidence as a list of steps; that used to raise AttributeError."""
        chain = {
            "type": "attack_chain",
            "title": "[CHAIN] SSRF to internal admin",
            "severity": "critical",
            "evidence": [{"step": "SSRF", "data": {"url": "http://169.254.169.254/"}}],
        }
        run = _run(_scan({"module_name": "ChainAnalyzer", "vulnerabilities": [chain]}))
        result = run["results"][0]
        assert result["level"] == "error"
        assert result["properties"]["evidence"] == {"details": chain["evidence"]}
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == TARGET

    @pytest.mark.parametrize("evidence", ["SSH-2.0-OpenSSH_8.9", None, 42])
    def test_scalar_or_missing_evidence(self, evidence):
        vuln = {"type": "banner", "severity": "info", "evidence": evidence}
        run = _run(_scan({"module": "protocol", "vulnerabilities": [vuln]}))
        assert run["results"][0]["level"] == "note"

    def test_null_fields_fall_back_to_defaults(self):
        vuln = {"type": None, "severity": None, "cwe_id": None, "evidence": {"payload": 1234}}
        run = _run(_scan({"module": "m", "vulnerabilities": [vuln, "not-a-dict"]}))
        assert len(run["results"]) == 1
        result = run["results"][0]
        assert result["ruleId"] == "WVS-UNKNOWN"
        assert result["level"] == "warning"
        assert result["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] == "1234"


# ── MITRE ATT&CK ──────────────────────────────────────────────────────


def _results():
    return [
        {"module_name": "xss_scanner", "vulnerabilities": [XSS]},
        {"module_name": "sqli_scanner", "vulnerabilities": [SQLI, {**SQLI, "title": "Second SQLi"}]},
        {"module": "headers", "vulnerabilities": [HEADER]},
    ]


class TestMitreTables:
    def test_every_technique_points_at_a_known_tactic(self):
        for vuln_type, techniques in VULN_TO_TECHNIQUE.items():
            assert techniques, vuln_type
            for tech in techniques:
                assert tech["tactic"] in TACTICS, (vuln_type, tech)
                assert tech["id"].startswith("T")

    def test_kill_chain_phases_use_known_tactics(self):
        for phase in KILL_CHAIN_PHASES:
            assert set(phase["tactics"]) <= set(TACTICS)


class TestMitreMapper:
    def test_map_findings_counts_techniques_and_tactics(self):
        mapper = MITREAttackMapper()
        mappings = mapper.map_findings(_results())

        assert len(mappings) == 4
        xss = mappings[0]
        assert xss["module"] == "xss_scanner"
        assert xss["severity"] == "high"
        assert {t["id"] for t in xss["techniques"]} == {t["id"] for t in VULN_TO_TECHNIQUE["xss"]}
        assert set(xss["tactics"]) == {t["tactic"] for t in VULN_TO_TECHNIQUE["xss"]}

        sqli_tech = VULN_TO_TECHNIQUE["sql_injection"][0]["id"]
        assert mapper.technique_hits[sqli_tech] >= 2
        assert mappings[3]["module"] == "headers"

    def test_map_findings_resets_between_calls(self):
        mapper = MITREAttackMapper()
        mapper.map_findings(_results())
        mapper.map_findings([{"module_name": "x", "vulnerabilities": [XSS]}])
        assert len(mapper.mappings) == 1
        assert sum(mapper.technique_hits.values()) == len(VULN_TO_TECHNIQUE["xss"])

    def test_lookup_direct_partial_and_fallback(self):
        mapper = MITREAttackMapper()
        assert mapper._lookup_techniques("ssrf") == VULN_TO_TECHNIQUE["ssrf"]
        assert mapper._lookup_techniques("blind_ssrf_oob") == VULN_TO_TECHNIQUE["ssrf"]
        assert mapper._lookup_techniques("totally_unknown_issue")[0]["id"] == "T1190"

    def test_missing_type_uses_the_generic_fallback(self):
        mapper = MITREAttackMapper()
        assert mapper._lookup_techniques("") == [
            {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "TA0001"}
        ]
        mappings = mapper.map_findings([{"module_name": "m", "vulnerabilities": [{"title": "untyped"}, None]}])
        assert len(mappings) == 1
        assert mappings[0]["techniques"][0]["id"] == "T1190"

    def test_navigator_layer_keeps_highest_severity(self):
        mapper = MITREAttackMapper()
        low = {"type": "xss", "title": "low xss", "severity": "low"}
        critical = {"type": "xss", "title": "critical xss", "severity": "critical"}
        mapper.map_findings([{"module_name": "m", "vulnerabilities": [low, critical]}])

        layer = mapper.generate_navigator_layer(name="L", description="D")
        assert layer["name"] == "L"
        assert layer["domain"] == "enterprise-attack"
        by_id = {t["techniqueID"]: t for t in layer["techniques"]}
        assert set(by_id) == {t["id"] for t in VULN_TO_TECHNIQUE["xss"]}
        for tech in by_id.values():
            assert tech["score"] == 100
            assert tech["color"] == "#ff0000"
            assert [m["value"] for m in tech["metadata"]] == ["low xss", "critical xss"]
            assert tech["tactic"] in {info["shortname"] for info in TACTICS.values()}
        sub = [t for t in layer["techniques"] if "." in t["techniqueID"]]
        assert all(t["showSubtechniques"] for t in sub)

    def test_heatmap_covers_every_tactic(self):
        mapper = MITREAttackMapper()
        mapper.map_findings(_results())
        heatmap = mapper.generate_heatmap()
        assert set(heatmap["tactics_coverage"]) == {info["name"] for info in TACTICS.values()}
        assert heatmap["total_techniques_mapped"] == len(mapper.technique_hits)
        for entry in heatmap["tactics_coverage"].values():
            assert 0 <= entry["intensity"] <= 1
        top = heatmap["top_techniques"][0]
        assert top["hit_count"] == max(mapper.technique_hits.values())
        assert top["name"] != top["id"]

    def test_kill_chain_coverage(self):
        mapper = MITREAttackMapper()
        empty = mapper.generate_kill_chain()
        assert empty["coverage_percentage"] == 0
        assert len(empty["phases"]) == len(KILL_CHAIN_PHASES)

        mapper.map_findings(_results())
        chain = mapper.generate_kill_chain()
        delivery = next(p for p in chain["phases"] if p["name"] == "Delivery")
        assert delivery["covered"] and delivery["findings_count"] >= 1
        covered = sum(p["covered"] for p in chain["phases"])
        assert chain["coverage_percentage"] == round(covered / len(KILL_CHAIN_PHASES) * 100, 1)

    def test_full_report(self):
        report = MITREAttackMapper().generate_full_report(_results(), target_url=TARGET)
        assert report["report_type"] == "mitre_attack"
        assert report["target"] == TARGET
        assert report["summary"]["total_findings_mapped"] == 4
        assert report["summary"]["top_tactic"] in {info["name"] for info in TACTICS.values()}
        assert report["navigator_layer"]["name"] == f"SENTINEL - {TARGET}"
        assert {"heatmap", "kill_chain", "mappings"} <= set(report)

    def test_full_report_without_findings(self):
        report = MITREAttackMapper().generate_full_report([], target_url=TARGET)
        assert report["summary"]["top_tactic"] == "N/A"
        assert report["navigator_layer"]["techniques"] == []

    def test_export_navigator_json(self, tmp_path):
        out = tmp_path / "layer.json"
        path = MITREAttackMapper().export_navigator_json(str(out), _results())
        assert path == str(out)
        layer = json.loads(out.read_text(encoding="utf-8"))
        assert layer["techniques"]
        assert layer["metadata"][2] == {"name": "total_findings", "value": "4"}

    def test_markdown_report(self):
        mapper = MITREAttackMapper()
        mapper.map_findings(_results())
        md = mapper.format_markdown_report()
        assert md.startswith("# MITRE ATT&CK Mapping Report")
        assert f"/ {len(TACTICS)}" in md
        assert "### Reflected XSS in q" in md
        assert "- **Module**: sqli_scanner" in md
        assert "**Kill Chain Coverage**:" in md
