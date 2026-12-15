"""CIDR ranges in program scope and exclusions."""

from __future__ import annotations

import pytest

from sentinel_dast.core import programs
from sentinel_dast.core.programs import ProgramError, program_from_dict


def _program(**raw):
    base = {"id": "acme", "name": "Acme", "scope": {"wildcards": ["*.example.com"]}}
    base.update(raw)
    return program_from_dict(base)


@pytest.fixture
def fake_dns(monkeypatch):
    table = {"api.example.com": ("203.0.113.10",), "vpn.example.com": ("10.20.30.40",)}
    programs._resolve.cache_clear()
    monkeypatch.setattr(programs, "_resolve", lambda host: table.get(host, ()))
    return table


def test_in_scope_ranges_match_addresses():
    program = _program(scope={"ips": ["192.0.2.0/24", "2001:db8::/32"]})
    assert program.allows("http://192.0.2.77/")[0]
    assert program.allows("https://[2001:db8::5]:8443/x")[0]
    assert not program.allows("http://198.51.100.1/")[0]


def test_excluded_range_blocks_an_address_and_a_hostname(fake_dns):
    program = _program(exclusions=["10.0.0.0/8"])
    assert not program.allows("http://10.1.2.3/")[0]
    allowed, reason = program.allows("https://vpn.example.com/")
    assert not allowed and "10.0.0.0/8" in reason
    assert program.allows("https://api.example.com/")[0]


def test_unresolvable_host_is_refused_when_ranges_are_excluded(fake_dns):
    allowed, reason = _program(exclusions=["10.0.0.0/8"]).allows("https://ghost.example.com/")
    assert not allowed and "does not resolve" in reason


def test_no_dns_lookup_without_excluded_ranges(monkeypatch):
    def boom(host):
        raise AssertionError("resolved without a reason")

    monkeypatch.setattr(programs, "_resolve", boom)
    assert _program(exclusions=["admin.example.com"]).allows("https://api.example.com/")[0]


def test_ranges_survive_loading_and_bad_ones_are_rejected():
    program = _program(exclusions=["10.0.0.0/8", "admin.example.com"], scope={"ips": ["192.0.2.9/24"]})
    assert program.exclusions == ["10.0.0.0/8", "admin.example.com"]
    assert program.scope.ips == ["192.0.2.0/24"]
    with pytest.raises(ProgramError):
        _program(scope={"ips": ["300.1.1.0/24"]})
