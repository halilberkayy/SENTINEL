"""Payload library tests: schema validity, filtering, and what every vector promises."""

import json
from pathlib import Path

import pytest

from sentinel_dast.core.payload_library import (
    CANARY_TOKEN,
    DATA_DIR,
    ORACLE_TYPES,
    SCHEMA_VERSION,
    PayloadLibrary,
    PayloadRecord,
    get_payload_library,
    payloads_for,
    validate_file,
)


@pytest.fixture(scope="module")
def library() -> PayloadLibrary:
    return PayloadLibrary(DATA_DIR)


class TestSchema:
    def test_every_file_validates(self, library):
        report = library.validate()
        assert report, "no payload files found"
        broken = {name: defects for name, defects in report.items() if defects}
        assert not broken, broken

    def test_every_file_is_v2(self):
        for path in sorted(DATA_DIR.glob("*.json")):
            raw = json.loads(path.read_text(encoding="utf-8"))
            assert raw.get("schema_version") == SCHEMA_VERSION, path.name
            assert raw.get("payloads"), path.name

    def test_validator_catches_a_broken_entry(self, tmp_path):
        broken = tmp_path / "broken.json"
        broken.write_text(
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "category": "broken",
                    "payloads": [{"id": "Bad-ID", "payload": "x", "oracle": {"type": "nope"}}],
                }
            ),
            encoding="utf-8",
        )
        defects = validate_file(broken)
        assert any("snake_case" in defect for defect in defects)
        assert any("oracle type" in defect for defect in defects)
        assert any("name" in defect for defect in defects)

    def test_validator_catches_bad_regex(self, tmp_path):
        broken = tmp_path / "badregex.json"
        broken.write_text(
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "category": "badregex",
                    "payloads": [
                        {"id": "x_1", "payload": "x", "name": "x", "oracle": {"type": "regex", "pattern": "([a"}}
                    ],
                }
            ),
            encoding="utf-8",
        )
        assert any("invalid regex" in defect for defect in validate_file(broken))


class TestCoverage:
    MINIMUM_PER_CATEGORY = {
        "sqli": 40,
        "xss": 30,
        "command_injection": 15,
        "lfi": 15,
        "ssrf": 15,
        "xxe": 10,
        "ssti": 20,
        "nosqli": 8,
        "crlf": 5,
        "mass_assignment": 6,
    }

    def test_categories_have_real_depth(self):
        stats = get_payload_library().stats()["categories"]
        for category, minimum in self.MINIMUM_PER_CATEGORY.items():
            assert stats.get(category, 0) >= minimum, f"{category}: {stats.get(category, 0)} < {minimum}"

    def test_most_vectors_are_automatically_provable(self):
        stats = get_payload_library().stats()
        assert stats["provable"] / stats["total"] > 0.85

    def test_every_oracle_type_is_known(self, library):
        for record in library.all_payloads():
            if record.oracle:
                assert record.oracle.get("type") in ORACLE_TYPES, record.id

    def test_boolean_pairs_have_a_sibling(self, library):
        for record in library.all_payloads():
            if record.oracle_type == "boolean_pair" and record.oracle.get("expected") is True:
                assert record.pair_payload, f"{record.id} has no pair_payload"
                assert record.pair_payload != record.payload


class TestFiltering:
    def test_technique_filter(self):
        records = payloads_for("sqli", technique="time_based")
        assert records
        assert all(r.technique == "time_based" for r in records)

    def test_context_filter_allows_multiple(self):
        records = payloads_for("sqli", contexts=["numeric", "string_single_quote"])
        assert records
        assert all(set(r.contexts) & {"numeric", "string_single_quote"} or not r.contexts for r in records)

    def test_tag_filter(self):
        waf = payloads_for("sqli", tags=["waf-bypass"])
        assert waf
        assert all("waf-bypass" in r.tags for r in waf)

    def test_severity_floor(self):
        critical = payloads_for("sqli", minimum_severity="critical")
        assert critical
        assert all(r.severity == "critical" for r in critical)

    def test_limit(self):
        assert len(payloads_for("sqli", limit=3)) == 3

    def test_unknown_category_is_empty_not_an_error(self):
        assert payloads_for("does_not_exist") == []


class TestRender:
    def test_canary_substitution_for_url_vectors(self):
        session_url = "https://cb.test/oob/abc"
        record = PayloadRecord(id="x", category="ssrf", payload="http://CANARY/probe", name="x", oracle={"type": "oob"})
        assert record.render(session_url) == "http://https://cb.test/oob/abc/probe"
        assert record.render() == "http://CANARY/probe"

    def test_uses_canary_count_is_reported(self):
        assert get_payload_library().stats()["uses_canary"] > 0

    def test_canary_token_constant_matches_payloads(self, library):
        for record in library.all_payloads():
            if record.oracle_type == "oob":
                assert CANARY_TOKEN in record.payload, record.id


class TestDataDirPath:
    def test_data_dir_is_inside_the_package(self):
        assert Path(DATA_DIR).is_dir()
        assert (Path(DATA_DIR) / "sqli.json").is_file()
