"""Program scope tests: what is in, what is out, and why exclusions win."""

import pytest

from sentinel_dast.core.programs import (
    ProgramError,
    ProgramStore,
    program_from_dict,
)


def example(**overrides):
    raw = {
        "id": "acme",
        "name": "Acme Bounty",
        "platform": "bugcrowd",
        "reward": {"min": 100, "max": 5000, "currency": "usd"},
        "scope": {
            "domains": ["acme.com"],
            "wildcards": ["*.acme.com"],
            "urls": ["https://api.acme.com/v2"],
        },
        "exclusions": ["status.acme.com", "*.internal.acme.com"],
    }
    raw.update(overrides)
    return program_from_dict(raw)


class TestScopeMatching:
    @pytest.mark.parametrize(
        ("target", "expected"),
        [
            ("acme.com", True),
            ("www.acme.com", True),
            ("deep.nested.acme.com", True),
            ("API.ACME.COM", True),
            ("https://app.acme.com/login?x=1", True),
            ("status.acme.com", False),
            ("dev.internal.acme.com", False),
            ("acme.com.evil.org", False),
            ("evilacme.com", False),
            ("elsewhere.org", False),
        ],
    )
    def test_allows(self, target, expected):
        assert example().allows(target)[0] is expected

    def test_exclusion_beats_wildcard(self):
        program = example()
        allowed, reason = program.allows("status.acme.com")
        assert not allowed
        assert "excluded" in reason

    def test_reason_names_the_matching_rule(self):
        allowed, reason = example().allows("app.acme.com")
        assert allowed
        assert "*.acme.com" in reason

    def test_ip_scope(self):
        program = program_from_dict({"id": "ip", "name": "IP", "scope": {"ips": ["203.0.113.10"]}})
        assert program.allows("203.0.113.10")[0]
        assert not program.allows("203.0.113.11")[0]

    def test_scanner_domains_include_wildcards(self):
        extra = example().scope_domains_for_scanner()
        assert "acme.com" in extra
        assert "*.acme.com" in extra


class TestValidation:
    def test_bad_id_rejected(self):
        with pytest.raises(ProgramError, match="invalid program id"):
            program_from_dict({"id": "Bad ID", "name": "x", "scope": {"domains": ["a.com"]}})

    def test_missing_name_rejected(self):
        with pytest.raises(ProgramError, match="name"):
            program_from_dict({"id": "acme", "name": "", "scope": {"domains": ["a.com"]}})

    def test_empty_scope_rejected(self):
        with pytest.raises(ProgramError, match="scope is empty"):
            program_from_dict({"id": "acme", "name": "Acme", "scope": {}})

    def test_bad_host_rejected(self):
        with pytest.raises(ProgramError, match="invalid scope host"):
            program_from_dict({"id": "acme", "name": "Acme", "scope": {"domains": ["not a host"]}})

    def test_reward_order_enforced(self):
        with pytest.raises(ProgramError, match="reward.min"):
            program_from_dict(
                {"id": "acme", "name": "Acme", "scope": {"domains": ["a.com"]}, "reward": {"min": 900, "max": 100}}
            )

    def test_unknown_platform_becomes_unknown(self):
        assert example(platform="notarealplatform").platform == "unknown"


class TestStore:
    def test_roundtrip(self, tmp_path):
        store = ProgramStore(tmp_path / "programs")
        program = example()
        path = store.save(program)
        assert path.is_file()

        reloaded = ProgramStore(tmp_path / "programs").load("acme")
        assert reloaded.name == program.name
        assert reloaded.allows("app.acme.com")[0]
        assert not reloaded.allows("status.acme.com")[0]

    def test_missing_program_lists_available(self, tmp_path):
        store = ProgramStore(tmp_path / "programs")
        store.save(example())
        with pytest.raises(ProgramError, match="have: acme"):
            store.load("nope")

    def test_id_filename_mismatch_rejected(self, tmp_path):
        directory = tmp_path / "programs"
        directory.mkdir()
        (directory / "other.yml").write_text("id: acme\nname: Acme\nscope:\n  domains: [acme.com]\n", encoding="utf-8")
        with pytest.raises(ProgramError, match="declares id 'acme'"):
            ProgramStore(directory).load("other")

    def test_required_headers_survive(self, tmp_path):
        store = ProgramStore(tmp_path / "programs")
        program = example(required_headers={"X-Bug-Bounty": "handle"})
        store.save(program)
        assert ProgramStore(tmp_path / "programs").load("acme").required_headers == {"X-Bug-Bounty": "handle"}
